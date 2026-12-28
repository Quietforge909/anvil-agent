use crate::{
    ClaimApplicability, ContextScope, EvidenceReference, MemoryAuthority, MemoryDraft, MemoryKind,
    MemoryScope, RecordSource, RetentionPolicy, SourceType,
};
use local_ai_core::{BranchId, ConversationId, MemoryId, ProfileId, ProjectId, TaskId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

const EXPERIENCE_SCHEMA: &str = "local-ai-experience-v1";
const MAX_FIELD_BYTES: usize = 16 * 1024;
const MAX_ENTITIES: usize = 32;
const MAX_ARTIFACTS: usize = 64;
const MAX_SOURCES: usize = 64;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExperienceContent {
    pub schema: String,
    pub action: String,
    pub outcome: String,
    pub environment: String,
    pub failure: Option<String>,
    pub entities: Vec<String>,
    pub artifacts: Vec<EvidenceReference>,
    pub advisory_only: bool,
    pub cannot_certify_completion: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExperienceDraft {
    pub memory_id: MemoryId,
    pub scope_kind: MemoryScope,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub action: String,
    pub outcome: String,
    pub environment: String,
    pub failure: Option<String>,
    pub entities: Vec<String>,
    pub artifacts: Vec<EvidenceReference>,
    pub sources: Vec<RecordSource>,
    pub provenance: String,
    pub authority: MemoryAuthority,
    pub created_at_ms: i64,
    pub observed_at_ms: i64,
    pub valid_from_ms: Option<i64>,
    pub valid_until_ms: Option<i64>,
    pub retention: RetentionPolicy,
}

impl ExperienceDraft {
    /// Convert a typed experience into the immutable memory record contract.
    /// Controller-observed outcomes require exact matching evidence handles;
    /// model-authored experiences remain proposals under the normal store API.
    ///
    /// # Errors
    ///
    /// Rejects malformed scope, content, entity/source identity, unsupported
    /// authority, missing controller evidence, or mismatched evidence handles.
    pub fn into_memory_draft(mut self) -> Result<MemoryDraft, ExperienceError> {
        validate_experience_draft(&mut self)?;
        let content = ExperienceContent {
            schema: EXPERIENCE_SCHEMA.into(),
            action: self.action,
            outcome: self.outcome,
            environment: self.environment,
            failure: self.failure,
            entities: self.entities,
            artifacts: self.artifacts,
            advisory_only: true,
            cannot_certify_completion: true,
        };
        let content = serde_json::to_string(&content)?;
        Ok(MemoryDraft {
            memory_id: self.memory_id,
            expected_prior: None,
            scope_kind: self.scope_kind,
            scope: self.scope,
            applicability: self.applicability,
            kind: MemoryKind::Procedure,
            content,
            sources: self.sources,
            provenance: self.provenance,
            derivation: None,
            authority: self.authority,
            created_at_ms: self.created_at_ms,
            observed_at_ms: self.observed_at_ms,
            valid_from_ms: self.valid_from_ms,
            valid_until_ms: self.valid_until_ms,
            retention: self.retention,
            supersedes: None,
            corrects: None,
        })
    }
}

/// Decode a canonical experience payload without accepting alternate JSON
/// representations that would hash differently under the memory record.
///
/// # Errors
///
/// Rejects invalid JSON, a wrong schema/boundary marker, malformed fields, or
/// bytes that are not the canonical serialization of the decoded payload.
pub fn decode_experience_content(content: &str) -> Result<ExperienceContent, ExperienceError> {
    let decoded: ExperienceContent = serde_json::from_str(content)?;
    validate_content(&decoded)?;
    if serde_json::to_string(&decoded)? != content {
        return Err(ExperienceError::NonCanonicalContent);
    }
    Ok(decoded)
}

pub(crate) fn validate_experience_memory_draft(draft: &MemoryDraft) -> Result<(), ExperienceError> {
    if draft.kind != MemoryKind::Procedure {
        return Ok(());
    }
    let Ok(candidate) = serde_json::from_str::<serde_json::Value>(&draft.content) else {
        return Ok(());
    };
    if candidate.get("schema").and_then(serde_json::Value::as_str) != Some(EXPERIENCE_SCHEMA) {
        return Ok(());
    }
    let content = decode_experience_content(&draft.content)?;
    match draft.authority {
        MemoryAuthority::ControllerObserved => {
            if content.artifacts.is_empty()
                || content.artifacts.iter().any(|artifact| {
                    !draft.sources.iter().any(|source| {
                        matches!(
                            source.source_type,
                            SourceType::ControllerEvidence | SourceType::ToolEvidence
                        ) && source.source_id == artifact.evidence_id
                            && source.source_sha256 == artifact.sha256
                    })
                })
            {
                return Err(ExperienceError::MissingControllerEvidence);
            }
        }
        MemoryAuthority::ModelProposal | MemoryAuthority::OwnerExplicit => {
            if !content.artifacts.is_empty() {
                return Err(ExperienceError::InvalidDraft);
            }
        }
        MemoryAuthority::OwnerCorrection | MemoryAuthority::ExternalUntrusted => {
            return Err(ExperienceError::UnsupportedAuthority);
        }
    }
    Ok(())
}

fn validate_experience_draft(draft: &mut ExperienceDraft) -> Result<(), ExperienceError> {
    validate_experience_shape(draft)?;
    normalize_and_validate_experience_links(draft)?;
    validate_experience_authority(draft)
}

fn validate_experience_shape(draft: &ExperienceDraft) -> Result<(), ExperienceError> {
    if !draft.memory_id.is_v7()
        || !draft.scope.owner_id.is_v7()
        || draft.created_at_ms < 0
        || draft.observed_at_ms < 0
        || draft.observed_at_ms > draft.created_at_ms
        || !valid_time_range(
            draft.valid_from_ms,
            draft.valid_until_ms,
            draft.retention.expires_at_ms,
        )
        || !draft.retention.delete_when_all_sources_deleted
        || !valid_text(&draft.action)
        || !valid_text(&draft.outcome)
        || !valid_text(&draft.environment)
        || draft
            .failure
            .as_ref()
            .is_some_and(|value| !valid_text(value))
        || !valid_text(&draft.provenance)
        || draft.entities.is_empty()
        || draft.entities.len() > MAX_ENTITIES
        || draft.artifacts.len() > MAX_ARTIFACTS
        || draft.sources.is_empty()
        || draft.sources.len() > MAX_SOURCES
        || !valid_scope(draft)
    {
        return Err(ExperienceError::InvalidDraft);
    }
    Ok(())
}

fn normalize_and_validate_experience_links(
    draft: &mut ExperienceDraft,
) -> Result<(), ExperienceError> {
    draft.entities.sort();
    if draft.entities.windows(2).any(|pair| pair[0] == pair[1])
        || draft.entities.iter().any(|entity| !valid_entity(entity))
    {
        return Err(ExperienceError::InvalidDraft);
    }
    draft.artifacts.sort_by(|left, right| {
        left.evidence_id
            .cmp(&right.evidence_id)
            .then_with(|| left.sha256.cmp(&right.sha256))
    });
    if draft
        .artifacts
        .windows(2)
        .any(|pair| pair[0].evidence_id == pair[1].evidence_id)
        || draft
            .artifacts
            .iter()
            .any(|artifact| !valid_source_text(&artifact.evidence_id) || artifact.bytes == 0)
    {
        return Err(ExperienceError::InvalidDraft);
    }
    let mut source_ids = BTreeSet::new();
    if draft.sources.iter().any(|source| {
        !valid_source_text(&source.source_id)
            || !valid_text(&source.provenance)
            || !source_ids.insert((
                source.source_type,
                source.source_id.clone(),
                source.source_sha256,
            ))
    }) {
        return Err(ExperienceError::InvalidDraft);
    }
    Ok(())
}

fn validate_experience_authority(draft: &ExperienceDraft) -> Result<(), ExperienceError> {
    match draft.authority {
        MemoryAuthority::ControllerObserved => {
            if draft.artifacts.is_empty()
                || draft.artifacts.iter().any(|artifact| {
                    !draft.sources.iter().any(|source| {
                        matches!(
                            source.source_type,
                            SourceType::ControllerEvidence | SourceType::ToolEvidence
                        ) && source.source_id == artifact.evidence_id
                            && source.source_sha256 == artifact.sha256
                    })
                })
            {
                return Err(ExperienceError::MissingControllerEvidence);
            }
        }
        MemoryAuthority::ModelProposal => {
            if !draft.artifacts.is_empty()
                || !draft
                    .sources
                    .iter()
                    .any(|source| source.source_type == SourceType::ModelProposal)
            {
                return Err(ExperienceError::InvalidDraft);
            }
        }
        MemoryAuthority::OwnerExplicit => {
            if !draft.artifacts.is_empty()
                || !draft
                    .sources
                    .iter()
                    .any(|source| source.source_type == SourceType::OwnerMessage)
            {
                return Err(ExperienceError::InvalidDraft);
            }
        }
        MemoryAuthority::OwnerCorrection | MemoryAuthority::ExternalUntrusted => {
            return Err(ExperienceError::UnsupportedAuthority);
        }
    }
    Ok(())
}

fn validate_content(content: &ExperienceContent) -> Result<(), ExperienceError> {
    if content.schema != EXPERIENCE_SCHEMA
        || !content.advisory_only
        || !content.cannot_certify_completion
        || !valid_text(&content.action)
        || !valid_text(&content.outcome)
        || !valid_text(&content.environment)
        || content
            .failure
            .as_ref()
            .is_some_and(|value| !valid_text(value))
        || content.entities.is_empty()
        || content.entities.len() > MAX_ENTITIES
        || content.entities.iter().any(|entity| !valid_entity(entity))
        || !content.entities.windows(2).all(|pair| pair[0] < pair[1])
        || content.artifacts.len() > MAX_ARTIFACTS
        || !content
            .artifacts
            .windows(2)
            .all(|pair| pair[0].evidence_id < pair[1].evidence_id)
        || content
            .artifacts
            .iter()
            .any(|artifact| !valid_source_text(&artifact.evidence_id) || artifact.bytes == 0)
    {
        return Err(ExperienceError::InvalidContent);
    }
    Ok(())
}

fn valid_scope(draft: &ExperienceDraft) -> bool {
    let ids_valid = draft.scope.profile_id.is_none_or(ProfileId::is_v7)
        && draft.scope.project_id.is_none_or(ProjectId::is_v7)
        && draft
            .scope
            .conversation_id
            .is_none_or(ConversationId::is_v7)
        && draft.applicability.task_id.is_none_or(TaskId::is_v7)
        && draft.applicability.branch_id.is_none_or(BranchId::is_v7)
        && draft
            .applicability
            .workspace_revision
            .as_ref()
            .is_none_or(|value| !value.trim().is_empty() && value.len() <= 512);
    ids_valid
        && match draft.scope_kind {
            MemoryScope::Conversation => draft.scope.conversation_id.is_some(),
            MemoryScope::Task => {
                draft.scope.conversation_id.is_some() && draft.applicability.task_id.is_some()
            }
            MemoryScope::Project => draft.scope.project_id.is_some(),
            MemoryScope::Profile => draft.scope.profile_id.is_some(),
            MemoryScope::OwnerGlobal => false,
        }
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_FIELD_BYTES
}

fn valid_source_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 1_024
}

fn valid_entity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
}

fn valid_time_range(
    valid_from_ms: Option<i64>,
    valid_until_ms: Option<i64>,
    expires_at_ms: Option<i64>,
) -> bool {
    if valid_from_ms.is_some_and(|value| value < 0)
        || valid_until_ms.is_some_and(|value| value < 0)
        || expires_at_ms.is_some_and(|value| value < 0)
        || matches!((valid_from_ms, valid_until_ms), (Some(from), Some(until)) if until <= from)
        || matches!((valid_from_ms, expires_at_ms), (Some(from), Some(expiry)) if expiry <= from)
    {
        return false;
    }
    true
}

#[derive(Debug, Error)]
pub enum ExperienceError {
    #[error("experience draft is invalid")]
    InvalidDraft,
    #[error("experience content is invalid")]
    InvalidContent,
    #[error("controller-observed experience lacks exact evidence")]
    MissingControllerEvidence,
    #[error("experience authority is unsupported")]
    UnsupportedAuthority,
    #[error("experience content is not canonical")]
    NonCanonicalContent,
    #[error("experience serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}
