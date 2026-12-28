//! Project-scoped, chat-attachable resume checkpoints.
//!
//! A checkpoint contains only integrity-bound references to state already
//! owned by the cumulative controller.  It is not a second memory system and
//! it never copies an entire conversation or project into a handoff note.

use local_ai_core::{
    ActionAttemptId, CheckpointId, ConversationId, IdempotencyKey, MessageId, OwnerId, PlanId,
    PlanNodeId, ProjectId, Sha256Digest, TaskId, WorkbenchId,
};
use local_ai_store::{EvidenceError, EvidenceReceipt, EvidenceStore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    ffi::OsStr,
    fs,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};
use thiserror::Error;
#[cfg(unix)]
use std::{fs::OpenOptions, os::unix::fs::{MetadataExt as _, OpenOptionsExt as _}};
#[cfg(windows)]
use local_ai_host::filesystem::Root as NativeRoot;

const STORE_VERSION: u16 = 1;
const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const CHECKPOINT_PREFIX: &str = "checkpoint-";
const CHECKPOINT_HEAD_PREFIX: &str = "checkpoint-head-";
const ATTACHMENT_PREFIX: &str = "attachment-";
const ATTACHMENT_HEAD_PREFIX: &str = "attachment-head-";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeProjectResumeCheckpointDraft {
    pub owner_id: OwnerId,
    pub project_id: ProjectId,
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub source_conversation_id: ConversationId,
    pub source_message_id: MessageId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub project_snapshot_sha256: Sha256Digest,
    pub project_workspace_revision: Sha256Digest,
    pub agent_session_evidence_sha256: Sha256Digest,
    pub agent_session_revision: u64,
    pub worker_checkpoint_id: CheckpointId,
    pub worker_checkpoint_integrity_sha256: Sha256Digest,
    pub current_action_attempt_id: Option<ActionAttemptId>,
    pub working_set_evidence_sha256: Option<Sha256Digest>,
    pub working_set_evidence_bytes: Option<u64>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeProjectResumeCheckpoint {
    pub version: u16,
    pub checkpoint_id: CheckpointId,
    pub revision: u64,
    pub owner_id: OwnerId,
    pub project_id: ProjectId,
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub source_conversation_id: ConversationId,
    pub source_message_id: MessageId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub project_snapshot_sha256: Sha256Digest,
    pub project_workspace_revision: Sha256Digest,
    pub agent_session_evidence_sha256: Sha256Digest,
    pub agent_session_revision: u64,
    pub worker_checkpoint_id: CheckpointId,
    pub worker_checkpoint_integrity_sha256: Sha256Digest,
    pub current_action_attempt_id: Option<ActionAttemptId>,
    pub working_set_evidence_sha256: Option<Sha256Digest>,
    pub working_set_evidence_bytes: Option<u64>,
    pub previous_checkpoint_evidence_sha256: Option<Sha256Digest>,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeProjectResumeCheckpointReceipt {
    pub checkpoint: CumulativeProjectResumeCheckpoint,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bytes: u64,
    pub replayed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeProjectResumeAttachmentRequest {
    pub owner_id: OwnerId,
    pub idempotency_key: IdempotencyKey,
    pub conversation_id: ConversationId,
    pub checkpoint_id: CheckpointId,
    pub expected_checkpoint_evidence_sha256: Sha256Digest,
    pub attached_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeProjectResumeAttachment {
    pub version: u16,
    pub revision: u64,
    pub owner_id: OwnerId,
    pub idempotency_key: IdempotencyKey,
    pub conversation_id: ConversationId,
    pub project_id: ProjectId,
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub checkpoint_id: CheckpointId,
    pub checkpoint_evidence_sha256: Sha256Digest,
    pub previous_attachment_evidence_sha256: Option<Sha256Digest>,
    pub attached_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeProjectResumeAttachmentReceipt {
    pub attachment: CumulativeProjectResumeAttachment,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bytes: u64,
    pub replayed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeProjectResumeIntegrity {
    pub checkpoints: usize,
    pub checkpoint_heads: usize,
    pub attachments: usize,
    pub attachment_heads: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckpointHead {
    version: u16,
    task_id: TaskId,
    revision: u64,
    checkpoint_id: CheckpointId,
    checkpoint_evidence_sha256: Sha256Digest,
    updated_at_ms: i64,
    integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct AttachmentHead {
    version: u16,
    conversation_id: ConversationId,
    revision: u64,
    idempotency_key: IdempotencyKey,
    attachment_evidence_sha256: Sha256Digest,
    updated_at_ms: i64,
    integrity_sha256: Sha256Digest,
}

pub struct CumulativeProjectResumeStore {
    root: PathBuf,
    #[cfg(windows)]
    _native_root: NativeRoot,
}

impl CumulativeProjectResumeStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, CumulativeProjectResumeError> {
        let root = root.as_ref();
        if !root.is_absolute() || root == Path::new("/") || root.parent().is_none() {
            return Err(CumulativeProjectResumeError::InvalidProfile);
        }
        create_private_directory(root)?;
        let root = root.canonicalize()?;
        validate_private_directory(&root)?;
        let store = Self {
            #[cfg(windows)]
            _native_root: NativeRoot::open(&root)?,
            root,
        };
        store.recover_incomplete_publications()?;
        Ok(store)
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn commit_checkpoint(
        &self,
        evidence: &EvidenceStore,
        draft: &CumulativeProjectResumeCheckpointDraft,
    ) -> Result<CumulativeProjectResumeCheckpointReceipt, CumulativeProjectResumeError> {
        validate_checkpoint_draft(draft)?;
        if let Some(current) = self.current_checkpoint(evidence, draft.task_id)?
            && checkpoint_matches_draft(&current.checkpoint, draft)
        {
            return Ok(CumulativeProjectResumeCheckpointReceipt {
                replayed: true,
                ..current
            });
        }
        let previous = self.checkpoint_head(draft.task_id)?;
        let revision = previous.as_ref().map_or(Ok(1), |head| {
            head.revision
                .checked_add(1)
                .ok_or(CumulativeProjectResumeError::LimitExceeded)
        })?;
        if previous
            .as_ref()
            .is_some_and(|head| draft.created_at_ms < head.updated_at_ms)
        {
            return Err(CumulativeProjectResumeError::InvalidCheckpoint);
        }
        let mut checkpoint = CumulativeProjectResumeCheckpoint {
            version: STORE_VERSION,
            checkpoint_id: CheckpointId::new(),
            revision,
            owner_id: draft.owner_id,
            project_id: draft.project_id,
            workbench_id: draft.workbench_id,
            task_id: draft.task_id,
            source_conversation_id: draft.source_conversation_id,
            source_message_id: draft.source_message_id,
            plan_id: draft.plan_id,
            plan_revision: draft.plan_revision,
            plan_integrity_sha256: draft.plan_integrity_sha256,
            node_id: draft.node_id,
            node_attempt_count: draft.node_attempt_count,
            workspace_revision: draft.workspace_revision.clone(),
            workspace_state_sha256: draft.workspace_state_sha256,
            project_snapshot_sha256: draft.project_snapshot_sha256,
            project_workspace_revision: draft.project_workspace_revision,
            agent_session_evidence_sha256: draft.agent_session_evidence_sha256,
            agent_session_revision: draft.agent_session_revision,
            worker_checkpoint_id: draft.worker_checkpoint_id,
            worker_checkpoint_integrity_sha256: draft.worker_checkpoint_integrity_sha256,
            current_action_attempt_id: draft.current_action_attempt_id,
            working_set_evidence_sha256: draft.working_set_evidence_sha256,
            working_set_evidence_bytes: draft.working_set_evidence_bytes,
            previous_checkpoint_evidence_sha256: previous
                .as_ref()
                .map(|head| head.checkpoint_evidence_sha256),
            created_at_ms: draft.created_at_ms,
            integrity_sha256: zero_digest(),
        };
        checkpoint.integrity_sha256 = checkpoint_digest(&checkpoint)?;
        validate_checkpoint(&checkpoint)?;
        verify_checkpoint_evidence(evidence, &checkpoint)?;
        let retained = evidence.put_bytes(&serde_json::to_vec(&checkpoint)?)?;
        write_new_record(
            &self.root,
            &self.checkpoint_staging_path(checkpoint.checkpoint_id),
            &self.checkpoint_path(checkpoint.checkpoint_id),
            &checkpoint,
        )?;
        let mut head = CheckpointHead {
            version: STORE_VERSION,
            task_id: checkpoint.task_id,
            revision: checkpoint.revision,
            checkpoint_id: checkpoint.checkpoint_id,
            checkpoint_evidence_sha256: retained.sha256,
            updated_at_ms: checkpoint.created_at_ms,
            integrity_sha256: zero_digest(),
        };
        head.integrity_sha256 = checkpoint_head_digest(&head)?;
        write_head(
            &self.root,
            &self.checkpoint_head_staging_path(checkpoint.task_id),
            &self.checkpoint_head_path(checkpoint.task_id),
            &head,
        )?;
        Ok(CumulativeProjectResumeCheckpointReceipt {
            checkpoint,
            evidence_sha256: retained.sha256,
            evidence_bytes: retained.bytes,
            replayed: false,
        })
    }

    pub fn current_checkpoint(
        &self,
        evidence: &EvidenceStore,
        task_id: TaskId,
    ) -> Result<Option<CumulativeProjectResumeCheckpointReceipt>, CumulativeProjectResumeError>
    {
        let Some(head) = self.checkpoint_head(task_id)? else {
            return Ok(None);
        };
        validate_checkpoint_head(&head)?;
        let checkpoint: CumulativeProjectResumeCheckpoint =
            read_record(&self.checkpoint_path(head.checkpoint_id))?;
        validate_checkpoint(&checkpoint)?;
        let retained = verify_json_evidence(evidence, &checkpoint)?;
        verify_checkpoint_evidence(evidence, &checkpoint)?;
        verify_checkpoint_lineage(evidence, &checkpoint)?;
        if checkpoint.task_id != task_id
            || checkpoint.checkpoint_id != head.checkpoint_id
            || checkpoint.revision != head.revision
            || retained.sha256 != head.checkpoint_evidence_sha256
        {
            return Err(CumulativeProjectResumeError::InvalidRecord);
        }
        Ok(Some(CumulativeProjectResumeCheckpointReceipt {
            checkpoint,
            evidence_sha256: retained.sha256,
            evidence_bytes: retained.bytes,
            replayed: true,
        }))
    }

    pub fn checkpoint(
        &self,
        evidence: &EvidenceStore,
        checkpoint_id: CheckpointId,
    ) -> Result<CumulativeProjectResumeCheckpointReceipt, CumulativeProjectResumeError> {
        let checkpoint: CumulativeProjectResumeCheckpoint =
            read_record(&self.checkpoint_path(checkpoint_id))?;
        validate_checkpoint(&checkpoint)?;
        if checkpoint.checkpoint_id != checkpoint_id {
            return Err(CumulativeProjectResumeError::InvalidRecord);
        }
        let retained = verify_json_evidence(evidence, &checkpoint)?;
        verify_checkpoint_evidence(evidence, &checkpoint)?;
        verify_checkpoint_lineage(evidence, &checkpoint)?;
        Ok(CumulativeProjectResumeCheckpointReceipt {
            checkpoint,
            evidence_sha256: retained.sha256,
            evidence_bytes: retained.bytes,
            replayed: true,
        })
    }

    pub fn attach(
        &self,
        evidence: &EvidenceStore,
        request: &CumulativeProjectResumeAttachmentRequest,
    ) -> Result<CumulativeProjectResumeAttachmentReceipt, CumulativeProjectResumeError> {
        validate_attachment_request(request)?;
        let checkpoint = self.checkpoint(evidence, request.checkpoint_id)?;
        if checkpoint.checkpoint.owner_id != request.owner_id
            || checkpoint.evidence_sha256 != request.expected_checkpoint_evidence_sha256
        {
            return Err(CumulativeProjectResumeError::CheckpointMismatch);
        }
        let record_path = self.attachment_path(request.idempotency_key);
        if path_entry_exists(&record_path)? {
            let attachment: CumulativeProjectResumeAttachment = read_record(&record_path)?;
            validate_attachment(&attachment)?;
            if !attachment_matches_request(&attachment, request) {
                return Err(CumulativeProjectResumeError::IdempotencyConflict);
            }
            let retained = verify_json_evidence(evidence, &attachment)?;
            return Ok(CumulativeProjectResumeAttachmentReceipt {
                attachment,
                evidence_sha256: retained.sha256,
                evidence_bytes: retained.bytes,
                replayed: true,
            });
        }
        let previous = self.attachment_head(request.conversation_id)?;
        let revision = previous.as_ref().map_or(Ok(1), |head| {
            head.revision
                .checked_add(1)
                .ok_or(CumulativeProjectResumeError::LimitExceeded)
        })?;
        if previous
            .as_ref()
            .is_some_and(|head| request.attached_at_ms < head.updated_at_ms)
        {
            return Err(CumulativeProjectResumeError::InvalidAttachment);
        }
        let mut attachment = CumulativeProjectResumeAttachment {
            version: STORE_VERSION,
            revision,
            owner_id: request.owner_id,
            idempotency_key: request.idempotency_key,
            conversation_id: request.conversation_id,
            project_id: checkpoint.checkpoint.project_id,
            workbench_id: checkpoint.checkpoint.workbench_id,
            task_id: checkpoint.checkpoint.task_id,
            checkpoint_id: checkpoint.checkpoint.checkpoint_id,
            checkpoint_evidence_sha256: checkpoint.evidence_sha256,
            previous_attachment_evidence_sha256: previous
                .as_ref()
                .map(|head| head.attachment_evidence_sha256),
            attached_at_ms: request.attached_at_ms,
            integrity_sha256: zero_digest(),
        };
        attachment.integrity_sha256 = attachment_digest(&attachment)?;
        validate_attachment(&attachment)?;
        let retained = evidence.put_bytes(&serde_json::to_vec(&attachment)?)?;
        write_new_record(
            &self.root,
            &self.attachment_staging_path(attachment.idempotency_key),
            &record_path,
            &attachment,
        )?;
        let mut head = AttachmentHead {
            version: STORE_VERSION,
            conversation_id: attachment.conversation_id,
            revision: attachment.revision,
            idempotency_key: attachment.idempotency_key,
            attachment_evidence_sha256: retained.sha256,
            updated_at_ms: attachment.attached_at_ms,
            integrity_sha256: zero_digest(),
        };
        head.integrity_sha256 = attachment_head_digest(&head)?;
        write_head(
            &self.root,
            &self.attachment_head_staging_path(attachment.conversation_id),
            &self.attachment_head_path(attachment.conversation_id),
            &head,
        )?;
        Ok(CumulativeProjectResumeAttachmentReceipt {
            attachment,
            evidence_sha256: retained.sha256,
            evidence_bytes: retained.bytes,
            replayed: false,
        })
    }

    pub fn current_attachment(
        &self,
        evidence: &EvidenceStore,
        conversation_id: ConversationId,
    ) -> Result<Option<CumulativeProjectResumeAttachmentReceipt>, CumulativeProjectResumeError>
    {
        let Some(head) = self.attachment_head(conversation_id)? else {
            return Ok(None);
        };
        validate_attachment_head(&head)?;
        let attachment: CumulativeProjectResumeAttachment =
            read_record(&self.attachment_path(head.idempotency_key))?;
        validate_attachment(&attachment)?;
        let retained = verify_json_evidence(evidence, &attachment)?;
        verify_attachment_lineage(evidence, &attachment)?;
        if attachment.conversation_id != conversation_id
            || attachment.revision != head.revision
            || attachment.idempotency_key != head.idempotency_key
            || retained.sha256 != head.attachment_evidence_sha256
        {
            return Err(CumulativeProjectResumeError::InvalidRecord);
        }
        Ok(Some(CumulativeProjectResumeAttachmentReceipt {
            attachment,
            evidence_sha256: retained.sha256,
            evidence_bytes: retained.bytes,
            replayed: true,
        }))
    }

    pub fn verify_all(
        &self,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<CumulativeProjectResumeIntegrity, CumulativeProjectResumeError> {
        self.recover_incomplete_publications()?;
        let mut integrity = CumulativeProjectResumeIntegrity {
            checkpoints: 0,
            checkpoint_heads: 0,
            attachments: 0,
            attachment_heads: 0,
        };
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| CumulativeProjectResumeError::InvalidRecord)?;
            let path = entry.path();
            if name.starts_with(CHECKPOINT_HEAD_PREFIX) && is_json_record_name(&name) {
                let head: CheckpointHead = read_record(&path)?;
                validate_checkpoint_head(&head)?;
                let current = self
                    .current_checkpoint(evidence, head.task_id)?
                    .ok_or(CumulativeProjectResumeError::InvalidRecord)?;
                if current.checkpoint.owner_id != owner_id
                    || path != self.checkpoint_head_path(head.task_id)
                {
                    return Err(CumulativeProjectResumeError::InvalidRecord);
                }
                integrity.checkpoint_heads = integrity.checkpoint_heads.saturating_add(1);
            } else if name.starts_with(CHECKPOINT_PREFIX) && is_json_record_name(&name) {
                let record: CumulativeProjectResumeCheckpoint = read_record(&path)?;
                validate_checkpoint(&record)?;
                if record.owner_id != owner_id || path != self.checkpoint_path(record.checkpoint_id)
                {
                    return Err(CumulativeProjectResumeError::InvalidRecord);
                }
                verify_json_evidence(evidence, &record)?;
                verify_checkpoint_evidence(evidence, &record)?;
                verify_checkpoint_lineage(evidence, &record)?;
                integrity.checkpoints = integrity.checkpoints.saturating_add(1);
            } else if name.starts_with(ATTACHMENT_HEAD_PREFIX) && is_json_record_name(&name) {
                let head: AttachmentHead = read_record(&path)?;
                validate_attachment_head(&head)?;
                let current = self
                    .current_attachment(evidence, head.conversation_id)?
                    .ok_or(CumulativeProjectResumeError::InvalidRecord)?;
                if current.attachment.owner_id != owner_id
                    || path != self.attachment_head_path(head.conversation_id)
                {
                    return Err(CumulativeProjectResumeError::InvalidRecord);
                }
                integrity.attachment_heads = integrity.attachment_heads.saturating_add(1);
            } else if name.starts_with(ATTACHMENT_PREFIX) && is_json_record_name(&name) {
                let record: CumulativeProjectResumeAttachment = read_record(&path)?;
                validate_attachment(&record)?;
                if record.owner_id != owner_id
                    || path != self.attachment_path(record.idempotency_key)
                {
                    return Err(CumulativeProjectResumeError::InvalidRecord);
                }
                verify_json_evidence(evidence, &record)?;
                verify_attachment_lineage(evidence, &record)?;
                let checkpoint = self.checkpoint(evidence, record.checkpoint_id)?;
                if checkpoint.evidence_sha256 != record.checkpoint_evidence_sha256
                    || checkpoint.checkpoint.owner_id != record.owner_id
                    || checkpoint.checkpoint.project_id != record.project_id
                    || checkpoint.checkpoint.workbench_id != record.workbench_id
                    || checkpoint.checkpoint.task_id != record.task_id
                {
                    return Err(CumulativeProjectResumeError::CheckpointMismatch);
                }
                integrity.attachments = integrity.attachments.saturating_add(1);
            } else {
                return Err(CumulativeProjectResumeError::InvalidRecord);
            }
        }
        Ok(integrity)
    }

    fn checkpoint_head(
        &self,
        task_id: TaskId,
    ) -> Result<Option<CheckpointHead>, CumulativeProjectResumeError> {
        read_optional_record(&self.checkpoint_head_path(task_id))
    }

    fn attachment_head(
        &self,
        conversation_id: ConversationId,
    ) -> Result<Option<AttachmentHead>, CumulativeProjectResumeError> {
        read_optional_record(&self.attachment_head_path(conversation_id))
    }

    fn recover_incomplete_publications(&self) -> Result<(), CumulativeProjectResumeError> {
        let mut staging = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| CumulativeProjectResumeError::InvalidRecord)?;
            if name.starts_with('.') || name.ends_with(".staging") {
                staging.push((name, entry.path()));
            }
        }
        staging.sort_by(|left, right| {
            recovery_priority(&left.0)
                .cmp(&recovery_priority(&right.0))
                .then_with(|| left.0.cmp(&right.0))
        });
        for (name, path) in staging {
            if name.starts_with(&format!(".{CHECKPOINT_HEAD_PREFIX}"))
                && name.ends_with(".json.staging")
            {
                let staged: CheckpointHead = read_record(&path)?;
                validate_checkpoint_head(&staged)?;
                let checkpoint: CumulativeProjectResumeCheckpoint =
                    read_record(&self.checkpoint_path(staged.checkpoint_id))?;
                validate_checkpoint(&checkpoint)?;
                if checkpoint.task_id != staged.task_id
                    || checkpoint.revision != staged.revision
                    || Sha256Digest::hash(&serde_json::to_vec(&checkpoint)?)
                        != staged.checkpoint_evidence_sha256
                {
                    return Err(CumulativeProjectResumeError::InvalidRecord);
                }
                recover_head(
                    &self.root,
                    &path,
                    &self.checkpoint_head_path(staged.task_id),
                    &staged,
                    validate_checkpoint_head,
                    |head| head.revision,
                )?;
            } else if name.starts_with(&format!(".{CHECKPOINT_PREFIX}"))
                && name.ends_with(".json.staging")
            {
                let staged: CumulativeProjectResumeCheckpoint = read_record(&path)?;
                validate_checkpoint(&staged)?;
                recover_record(
                    &self.root,
                    &path,
                    &self.checkpoint_path(staged.checkpoint_id),
                    &staged,
                )?;
            } else if name.starts_with(&format!(".{ATTACHMENT_HEAD_PREFIX}"))
                && name.ends_with(".json.staging")
            {
                let staged: AttachmentHead = read_record(&path)?;
                validate_attachment_head(&staged)?;
                let attachment: CumulativeProjectResumeAttachment =
                    read_record(&self.attachment_path(staged.idempotency_key))?;
                validate_attachment(&attachment)?;
                if attachment.conversation_id != staged.conversation_id
                    || attachment.revision != staged.revision
                    || Sha256Digest::hash(&serde_json::to_vec(&attachment)?)
                        != staged.attachment_evidence_sha256
                {
                    return Err(CumulativeProjectResumeError::InvalidRecord);
                }
                recover_head(
                    &self.root,
                    &path,
                    &self.attachment_head_path(staged.conversation_id),
                    &staged,
                    validate_attachment_head,
                    |head| head.revision,
                )?;
            } else if name.starts_with(&format!(".{ATTACHMENT_PREFIX}"))
                && name.ends_with(".json.staging")
            {
                let staged: CumulativeProjectResumeAttachment = read_record(&path)?;
                validate_attachment(&staged)?;
                recover_record(
                    &self.root,
                    &path,
                    &self.attachment_path(staged.idempotency_key),
                    &staged,
                )?;
            } else {
                return Err(CumulativeProjectResumeError::IncompletePublication);
            }
        }
        self.recover_orphan_checkpoint_heads()?;
        self.recover_orphan_attachment_heads()?;
        Ok(())
    }

    fn recover_orphan_checkpoint_heads(&self) -> Result<(), CumulativeProjectResumeError> {
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let path = entry?.path();
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .ok_or(CumulativeProjectResumeError::InvalidRecord)?;
            if name.starts_with(CHECKPOINT_PREFIX)
                && !name.starts_with(CHECKPOINT_HEAD_PREFIX)
                && is_json_record_name(name)
            {
                let record: CumulativeProjectResumeCheckpoint = read_record(&path)?;
                validate_checkpoint(&record)?;
                if path != self.checkpoint_path(record.checkpoint_id) {
                    return Err(CumulativeProjectResumeError::InvalidRecord);
                }
                records.push(record);
            }
        }
        loop {
            let mut candidates = Vec::new();
            for record in &records {
                let current = self.checkpoint_head(record.task_id)?;
                let follows_head = current.as_ref().map_or_else(
                    || record.revision == 1 && record.previous_checkpoint_evidence_sha256.is_none(),
                    |head| {
                        head.revision.checked_add(1) == Some(record.revision)
                            && record.previous_checkpoint_evidence_sha256
                                == Some(head.checkpoint_evidence_sha256)
                    },
                );
                if follows_head {
                    candidates.push(record);
                }
            }
            if candidates.is_empty() {
                break;
            }
            candidates.sort_by_key(|record| (record.task_id, record.checkpoint_id));
            for pair in candidates.windows(2) {
                if pair[0].task_id == pair[1].task_id {
                    return Err(CumulativeProjectResumeError::IncompletePublication);
                }
            }
            for checkpoint in candidates {
                let mut head = CheckpointHead {
                    version: STORE_VERSION,
                    task_id: checkpoint.task_id,
                    revision: checkpoint.revision,
                    checkpoint_id: checkpoint.checkpoint_id,
                    checkpoint_evidence_sha256: Sha256Digest::hash(&serde_json::to_vec(
                        checkpoint,
                    )?),
                    updated_at_ms: checkpoint.created_at_ms,
                    integrity_sha256: zero_digest(),
                };
                head.integrity_sha256 = checkpoint_head_digest(&head)?;
                write_head(
                    &self.root,
                    &self.checkpoint_head_staging_path(checkpoint.task_id),
                    &self.checkpoint_head_path(checkpoint.task_id),
                    &head,
                )?;
            }
        }
        Ok(())
    }

    fn recover_orphan_attachment_heads(&self) -> Result<(), CumulativeProjectResumeError> {
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let path = entry?.path();
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .ok_or(CumulativeProjectResumeError::InvalidRecord)?;
            if name.starts_with(ATTACHMENT_PREFIX)
                && !name.starts_with(ATTACHMENT_HEAD_PREFIX)
                && is_json_record_name(name)
            {
                let record: CumulativeProjectResumeAttachment = read_record(&path)?;
                validate_attachment(&record)?;
                if path != self.attachment_path(record.idempotency_key) {
                    return Err(CumulativeProjectResumeError::InvalidRecord);
                }
                records.push(record);
            }
        }
        loop {
            let mut candidates = Vec::new();
            for record in &records {
                let current = self.attachment_head(record.conversation_id)?;
                let follows_head = current.as_ref().map_or_else(
                    || record.revision == 1 && record.previous_attachment_evidence_sha256.is_none(),
                    |head| {
                        head.revision.checked_add(1) == Some(record.revision)
                            && record.previous_attachment_evidence_sha256
                                == Some(head.attachment_evidence_sha256)
                    },
                );
                if follows_head {
                    candidates.push(record);
                }
            }
            if candidates.is_empty() {
                break;
            }
            candidates.sort_by_key(|record| (record.conversation_id, record.idempotency_key));
            for pair in candidates.windows(2) {
                if pair[0].conversation_id == pair[1].conversation_id {
                    return Err(CumulativeProjectResumeError::IncompletePublication);
                }
            }
            for attachment in candidates {
                let mut head = AttachmentHead {
                    version: STORE_VERSION,
                    conversation_id: attachment.conversation_id,
                    revision: attachment.revision,
                    idempotency_key: attachment.idempotency_key,
                    attachment_evidence_sha256: Sha256Digest::hash(&serde_json::to_vec(
                        attachment,
                    )?),
                    updated_at_ms: attachment.attached_at_ms,
                    integrity_sha256: zero_digest(),
                };
                head.integrity_sha256 = attachment_head_digest(&head)?;
                write_head(
                    &self.root,
                    &self.attachment_head_staging_path(attachment.conversation_id),
                    &self.attachment_head_path(attachment.conversation_id),
                    &head,
                )?;
            }
        }
        Ok(())
    }

    fn checkpoint_path(&self, checkpoint_id: CheckpointId) -> PathBuf {
        self.root
            .join(format!("{CHECKPOINT_PREFIX}{checkpoint_id}.json"))
    }

    fn checkpoint_staging_path(&self, checkpoint_id: CheckpointId) -> PathBuf {
        self.root
            .join(format!(".{CHECKPOINT_PREFIX}{checkpoint_id}.json.staging"))
    }

    fn checkpoint_head_path(&self, task_id: TaskId) -> PathBuf {
        self.root
            .join(format!("{CHECKPOINT_HEAD_PREFIX}{task_id}.json"))
    }

    fn checkpoint_head_staging_path(&self, task_id: TaskId) -> PathBuf {
        self.root
            .join(format!(".{CHECKPOINT_HEAD_PREFIX}{task_id}.json.staging"))
    }

    fn attachment_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!("{ATTACHMENT_PREFIX}{key}.json"))
    }

    fn attachment_staging_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root
            .join(format!(".{ATTACHMENT_PREFIX}{key}.json.staging"))
    }

    fn attachment_head_path(&self, conversation_id: ConversationId) -> PathBuf {
        self.root
            .join(format!("{ATTACHMENT_HEAD_PREFIX}{conversation_id}.json"))
    }

    fn attachment_head_staging_path(&self, conversation_id: ConversationId) -> PathBuf {
        self.root.join(format!(
            ".{ATTACHMENT_HEAD_PREFIX}{conversation_id}.json.staging"
        ))
    }
}

fn checkpoint_matches_draft(
    checkpoint: &CumulativeProjectResumeCheckpoint,
    draft: &CumulativeProjectResumeCheckpointDraft,
) -> bool {
    checkpoint.owner_id == draft.owner_id
        && checkpoint.project_id == draft.project_id
        && checkpoint.workbench_id == draft.workbench_id
        && checkpoint.task_id == draft.task_id
        && checkpoint.source_conversation_id == draft.source_conversation_id
        && checkpoint.source_message_id == draft.source_message_id
        && checkpoint.plan_id == draft.plan_id
        && checkpoint.plan_revision == draft.plan_revision
        && checkpoint.plan_integrity_sha256 == draft.plan_integrity_sha256
        && checkpoint.node_id == draft.node_id
        && checkpoint.node_attempt_count == draft.node_attempt_count
        && checkpoint.workspace_revision == draft.workspace_revision
        && checkpoint.workspace_state_sha256 == draft.workspace_state_sha256
        && checkpoint.project_snapshot_sha256 == draft.project_snapshot_sha256
        && checkpoint.project_workspace_revision == draft.project_workspace_revision
        && checkpoint.agent_session_evidence_sha256 == draft.agent_session_evidence_sha256
        && checkpoint.agent_session_revision == draft.agent_session_revision
        && checkpoint.worker_checkpoint_id == draft.worker_checkpoint_id
        && checkpoint.worker_checkpoint_integrity_sha256 == draft.worker_checkpoint_integrity_sha256
        && checkpoint.current_action_attempt_id == draft.current_action_attempt_id
        && checkpoint.working_set_evidence_sha256 == draft.working_set_evidence_sha256
        && checkpoint.working_set_evidence_bytes == draft.working_set_evidence_bytes
}

fn attachment_matches_request(
    attachment: &CumulativeProjectResumeAttachment,
    request: &CumulativeProjectResumeAttachmentRequest,
) -> bool {
    attachment.owner_id == request.owner_id
        && attachment.idempotency_key == request.idempotency_key
        && attachment.conversation_id == request.conversation_id
        && attachment.checkpoint_id == request.checkpoint_id
        && attachment.checkpoint_evidence_sha256 == request.expected_checkpoint_evidence_sha256
        && attachment.attached_at_ms == request.attached_at_ms
}

fn validate_checkpoint_draft(
    draft: &CumulativeProjectResumeCheckpointDraft,
) -> Result<(), CumulativeProjectResumeError> {
    if !draft.owner_id.is_v7()
        || !draft.project_id.is_v7()
        || !draft.workbench_id.is_v7()
        || !draft.task_id.is_v7()
        || !draft.source_conversation_id.is_v7()
        || !draft.source_message_id.is_v7()
        || !draft.plan_id.is_v7()
        || draft.plan_revision == 0
        || draft.plan_integrity_sha256 == zero_digest()
        || !draft.node_id.is_v7()
        || draft.node_attempt_count == 0
        || draft.workspace_revision.is_empty()
        || draft.workspace_state_sha256 == zero_digest()
        || draft.project_snapshot_sha256 == zero_digest()
        || draft.project_workspace_revision == zero_digest()
        || draft.agent_session_evidence_sha256 == zero_digest()
        || draft.agent_session_revision == 0
        || !draft.worker_checkpoint_id.is_v7()
        || draft.worker_checkpoint_integrity_sha256 == zero_digest()
        || draft
            .current_action_attempt_id
            .is_some_and(|value| !value.is_v7())
        || draft.working_set_evidence_sha256.is_some() != draft.working_set_evidence_bytes.is_some()
        || draft
            .working_set_evidence_sha256
            .is_some_and(|value| value == zero_digest())
        || draft.working_set_evidence_bytes == Some(0)
        || draft.created_at_ms < 0
    {
        return Err(CumulativeProjectResumeError::InvalidCheckpoint);
    }
    Ok(())
}

fn validate_checkpoint(
    checkpoint: &CumulativeProjectResumeCheckpoint,
) -> Result<(), CumulativeProjectResumeError> {
    validate_checkpoint_draft(&CumulativeProjectResumeCheckpointDraft {
        owner_id: checkpoint.owner_id,
        project_id: checkpoint.project_id,
        workbench_id: checkpoint.workbench_id,
        task_id: checkpoint.task_id,
        source_conversation_id: checkpoint.source_conversation_id,
        source_message_id: checkpoint.source_message_id,
        plan_id: checkpoint.plan_id,
        plan_revision: checkpoint.plan_revision,
        plan_integrity_sha256: checkpoint.plan_integrity_sha256,
        node_id: checkpoint.node_id,
        node_attempt_count: checkpoint.node_attempt_count,
        workspace_revision: checkpoint.workspace_revision.clone(),
        workspace_state_sha256: checkpoint.workspace_state_sha256,
        project_snapshot_sha256: checkpoint.project_snapshot_sha256,
        project_workspace_revision: checkpoint.project_workspace_revision,
        agent_session_evidence_sha256: checkpoint.agent_session_evidence_sha256,
        agent_session_revision: checkpoint.agent_session_revision,
        worker_checkpoint_id: checkpoint.worker_checkpoint_id,
        worker_checkpoint_integrity_sha256: checkpoint.worker_checkpoint_integrity_sha256,
        current_action_attempt_id: checkpoint.current_action_attempt_id,
        working_set_evidence_sha256: checkpoint.working_set_evidence_sha256,
        working_set_evidence_bytes: checkpoint.working_set_evidence_bytes,
        created_at_ms: checkpoint.created_at_ms,
    })?;
    if checkpoint.version != STORE_VERSION
        || !checkpoint.checkpoint_id.is_v7()
        || checkpoint.revision == 0
        || checkpoint
            .previous_checkpoint_evidence_sha256
            .is_some_and(|value| value == zero_digest())
        || checkpoint.integrity_sha256 == zero_digest()
        || checkpoint.integrity_sha256 != checkpoint_digest(checkpoint)?
    {
        return Err(CumulativeProjectResumeError::InvalidCheckpoint);
    }
    Ok(())
}

fn validate_attachment_request(
    request: &CumulativeProjectResumeAttachmentRequest,
) -> Result<(), CumulativeProjectResumeError> {
    if !request.owner_id.is_v7()
        || !request.idempotency_key.is_v7()
        || !request.conversation_id.is_v7()
        || !request.checkpoint_id.is_v7()
        || request.expected_checkpoint_evidence_sha256 == zero_digest()
        || request.attached_at_ms < 0
    {
        return Err(CumulativeProjectResumeError::InvalidAttachment);
    }
    Ok(())
}

fn validate_attachment(
    attachment: &CumulativeProjectResumeAttachment,
) -> Result<(), CumulativeProjectResumeError> {
    if attachment.version != STORE_VERSION
        || attachment.revision == 0
        || !attachment.owner_id.is_v7()
        || !attachment.idempotency_key.is_v7()
        || !attachment.conversation_id.is_v7()
        || !attachment.project_id.is_v7()
        || !attachment.workbench_id.is_v7()
        || !attachment.task_id.is_v7()
        || !attachment.checkpoint_id.is_v7()
        || attachment.checkpoint_evidence_sha256 == zero_digest()
        || attachment
            .previous_attachment_evidence_sha256
            .is_some_and(|value| value == zero_digest())
        || attachment.attached_at_ms < 0
        || attachment.integrity_sha256 == zero_digest()
        || attachment.integrity_sha256 != attachment_digest(attachment)?
    {
        return Err(CumulativeProjectResumeError::InvalidAttachment);
    }
    Ok(())
}

fn validate_checkpoint_head(head: &CheckpointHead) -> Result<(), CumulativeProjectResumeError> {
    if head.version != STORE_VERSION
        || !head.task_id.is_v7()
        || head.revision == 0
        || !head.checkpoint_id.is_v7()
        || head.checkpoint_evidence_sha256 == zero_digest()
        || head.updated_at_ms < 0
        || head.integrity_sha256 == zero_digest()
        || head.integrity_sha256 != checkpoint_head_digest(head)?
    {
        return Err(CumulativeProjectResumeError::InvalidRecord);
    }
    Ok(())
}

fn validate_attachment_head(head: &AttachmentHead) -> Result<(), CumulativeProjectResumeError> {
    if head.version != STORE_VERSION
        || !head.conversation_id.is_v7()
        || head.revision == 0
        || !head.idempotency_key.is_v7()
        || head.attachment_evidence_sha256 == zero_digest()
        || head.updated_at_ms < 0
        || head.integrity_sha256 == zero_digest()
        || head.integrity_sha256 != attachment_head_digest(head)?
    {
        return Err(CumulativeProjectResumeError::InvalidRecord);
    }
    Ok(())
}

fn checkpoint_digest(
    checkpoint: &CumulativeProjectResumeCheckpoint,
) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = checkpoint.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn attachment_digest(
    attachment: &CumulativeProjectResumeAttachment,
) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = attachment.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn checkpoint_head_digest(head: &CheckpointHead) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = head.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn attachment_head_digest(head: &AttachmentHead) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = head.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn digest_json<T: Serialize>(value: &T) -> Result<Sha256Digest, serde_json::Error> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

fn verify_json_evidence<T: Serialize>(
    evidence: &EvidenceStore,
    value: &T,
) -> Result<EvidenceReceipt, CumulativeProjectResumeError> {
    let bytes = serde_json::to_vec(value)?;
    let sha256 = Sha256Digest::hash(&bytes);
    let receipt = evidence.verify(sha256)?;
    if receipt.bytes != u64::try_from(bytes.len()).unwrap_or(u64::MAX) {
        return Err(CumulativeProjectResumeError::EvidenceMismatch);
    }
    Ok(receipt)
}

fn verify_checkpoint_evidence(
    evidence: &EvidenceStore,
    checkpoint: &CumulativeProjectResumeCheckpoint,
) -> Result<(), CumulativeProjectResumeError> {
    evidence.verify(checkpoint.agent_session_evidence_sha256)?;
    match (
        checkpoint.working_set_evidence_sha256,
        checkpoint.working_set_evidence_bytes,
    ) {
        (Some(sha256), Some(expected_bytes)) => {
            let receipt = evidence.verify(sha256)?;
            if receipt.bytes != expected_bytes {
                return Err(CumulativeProjectResumeError::EvidenceMismatch);
            }
        }
        (None, None) => {}
        _ => return Err(CumulativeProjectResumeError::InvalidCheckpoint),
    }
    Ok(())
}

fn verify_checkpoint_lineage(
    evidence: &EvidenceStore,
    checkpoint: &CumulativeProjectResumeCheckpoint,
) -> Result<(), CumulativeProjectResumeError> {
    match (
        checkpoint.revision,
        checkpoint.previous_checkpoint_evidence_sha256,
    ) {
        (1, None) => Ok(()),
        (1, Some(_)) | (_, None) => Err(CumulativeProjectResumeError::InvalidCheckpoint),
        (revision, Some(previous_sha256)) => {
            let retained = evidence.verify(previous_sha256)?;
            let bytes =
                evidence.read_verified(previous_sha256, retained.bytes, MAX_RECORD_BYTES)?;
            let previous: CumulativeProjectResumeCheckpoint = serde_json::from_slice(&bytes)?;
            validate_checkpoint(&previous)?;
            if previous.task_id != checkpoint.task_id
                || previous.owner_id != checkpoint.owner_id
                || previous.project_id != checkpoint.project_id
                || previous.workbench_id != checkpoint.workbench_id
                || previous.revision.checked_add(1) != Some(revision)
                || Sha256Digest::hash(&serde_json::to_vec(&previous)?) != previous_sha256
            {
                return Err(CumulativeProjectResumeError::InvalidCheckpoint);
            }
            Ok(())
        }
    }
}

fn verify_attachment_lineage(
    evidence: &EvidenceStore,
    attachment: &CumulativeProjectResumeAttachment,
) -> Result<(), CumulativeProjectResumeError> {
    match (
        attachment.revision,
        attachment.previous_attachment_evidence_sha256,
    ) {
        (1, None) => Ok(()),
        (1, Some(_)) | (_, None) => Err(CumulativeProjectResumeError::InvalidAttachment),
        (revision, Some(previous_sha256)) => {
            let retained = evidence.verify(previous_sha256)?;
            let bytes =
                evidence.read_verified(previous_sha256, retained.bytes, MAX_RECORD_BYTES)?;
            let previous: CumulativeProjectResumeAttachment = serde_json::from_slice(&bytes)?;
            validate_attachment(&previous)?;
            if previous.owner_id != attachment.owner_id
                || previous.conversation_id != attachment.conversation_id
                || previous.revision.checked_add(1) != Some(revision)
                || Sha256Digest::hash(&serde_json::to_vec(&previous)?) != previous_sha256
            {
                return Err(CumulativeProjectResumeError::InvalidAttachment);
            }
            Ok(())
        }
    }
}

fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T, CumulativeProjectResumeError> {
    validate_private_file(path)?;
    #[cfg(unix)]
    let input = fs::File::open(path)?;
    #[cfg(windows)]
    let input = crate::private_state::open_read(path)?;
    if input.metadata()?.len() > MAX_RECORD_BYTES {
        return Err(CumulativeProjectResumeError::LimitExceeded);
    }
    let mut bytes = Vec::new();
    input
        .take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        return Err(CumulativeProjectResumeError::LimitExceeded);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn read_optional_record<T: DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, CumulativeProjectResumeError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(read_record(path)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn recovery_priority(name: &str) -> u8 {
    u8::from(name.contains("-head-"))
}

fn is_json_record_name(name: &str) -> bool {
    Path::new(name).extension() == Some(OsStr::new("json"))
}

fn recover_record<T>(
    root: &Path,
    staging: &Path,
    destination: &Path,
    staged: &T,
) -> Result<(), CumulativeProjectResumeError>
where
    T: DeserializeOwned + Eq,
{
    if path_entry_exists(destination)? {
        let published: T = read_record(destination)?;
        if published != *staged {
            return Err(CumulativeProjectResumeError::IncompletePublication);
        }
        fs::remove_file(staging)?;
    } else {
        publish(root, staging, destination, false)?;
        validate_private_file(destination)?;
    }
    sync_directory(root)
}

fn recover_head<T, V, R>(
    root: &Path,
    staging: &Path,
    destination: &Path,
    staged: &T,
    validate: V,
    revision: R,
) -> Result<(), CumulativeProjectResumeError>
where
    T: DeserializeOwned + Eq,
    V: Fn(&T) -> Result<(), CumulativeProjectResumeError>,
    R: Fn(&T) -> u64,
{
    if path_entry_exists(destination)? {
        let published: T = read_record(destination)?;
        validate(&published)?;
        match revision(&published).cmp(&revision(staged)) {
            std::cmp::Ordering::Greater => fs::remove_file(staging)?,
            std::cmp::Ordering::Equal if published == *staged => fs::remove_file(staging)?,
            std::cmp::Ordering::Equal => {
                return Err(CumulativeProjectResumeError::IncompletePublication);
            }
            std::cmp::Ordering::Less => {
                publish(root, staging, destination, true)?;
                validate_private_file(destination)?;
            }
        }
    } else {
        publish(root, staging, destination, true)?;
        validate_private_file(destination)?;
    }
    sync_directory(root)
}

fn write_new_record<T: Serialize>(
    root: &Path,
    staging: &Path,
    destination: &Path,
    value: &T,
) -> Result<(), CumulativeProjectResumeError> {
    if path_entry_exists(staging)? || path_entry_exists(destination)? {
        return Err(CumulativeProjectResumeError::IncompletePublication);
    }
    write_staging(staging, value)?;
    publish(root, staging, destination, false)?;
    sync_directory(root)?;
    validate_private_file(destination)
}

fn write_head<T: Serialize>(
    root: &Path,
    staging: &Path,
    destination: &Path,
    value: &T,
) -> Result<(), CumulativeProjectResumeError> {
    if path_entry_exists(staging)? {
        return Err(CumulativeProjectResumeError::IncompletePublication);
    }
    write_staging(staging, value)?;
    publish(root, staging, destination, true)?;
    sync_directory(root)?;
    validate_private_file(destination)
}


// The controller serializes this store. Immutable records never replace an
// existing record; mutable heads retain the original checked replacement.
fn publish(
    root: &Path,
    staging: &Path,
    destination: &Path,
    replace: bool,
) -> Result<(), CumulativeProjectResumeError> {
    #[cfg(unix)]
    {
        let _ = (root, replace);
        fs::rename(staging, destination)?;
    }
    #[cfg(windows)]
    {
        if staging.parent() != Some(root) || destination.parent() != Some(root) {
            return Err(CumulativeProjectResumeError::UnsafeStateObject);
        }
        validate_private_file(staging)?;
        if path_entry_exists(destination)? {
            validate_private_file(destination)?;
        }
        let pinned = NativeRoot::open(root)?;
        let name = |p: &Path| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(str::to_owned)
                .ok_or(CumulativeProjectResumeError::UnsafeStateObject)
        };
        let source = name(staging)?;
        let target = name(destination)?;
        if replace {
            pinned.replace_child(&source, &target)
        } else {
            pinned.rename_child_no_replace(&source, &target)
        }
        .map_err(std::io::Error::other)?;
    }
    Ok(())
}

fn write_staging<T: Serialize>(path: &Path, value: &T) -> Result<(), CumulativeProjectResumeError> {
    let bytes = serde_json::to_vec(value)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        return Err(CumulativeProjectResumeError::LimitExceeded);
    }
    #[cfg(unix)]
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    #[cfg(windows)]
    let mut output = local_ai_host::private_fs::create_file(path, false)?;
    output.write_all(&bytes)?;
    output.sync_all()?;
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<(), CumulativeProjectResumeError> {
    match fs::symlink_metadata(path) {
        Ok(_) => validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            local_ai_host::private_fs::create_directory(path)?;
            sync_directory(
                path.parent()
                    .ok_or(CumulativeProjectResumeError::UnsafeStateObject)?,
            )?;
            validate_private_directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

fn validate_private_directory(path: &Path) -> Result<(), CumulativeProjectResumeError> {
    #[cfg(unix)]
    {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(CumulativeProjectResumeError::UnsafeStateObject);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        if !path.is_dir()
            || !local_ai_host::is_canonical_path(path)?
            || !local_ai_host::private_fs::is_owner_private(path)?
        {
            return Err(CumulativeProjectResumeError::UnsafeStateObject);
        }
        let _pin = NativeRoot::open(path)?;
        Ok(())
    }
}

fn validate_private_file(path: &Path) -> Result<(), CumulativeProjectResumeError> {
    #[cfg(unix)]
    {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(CumulativeProjectResumeError::UnsafeStateObject);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        match crate::private_state::open_read(path) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(error.into()),
            Err(_) => Err(CumulativeProjectResumeError::UnsafeStateObject),
        }
    }
}

fn path_entry_exists(path: &Path) -> Result<bool, CumulativeProjectResumeError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn sync_directory(path: &Path) -> Result<(), CumulativeProjectResumeError> {
    local_ai_host::private_fs::sync_directory(path)?;
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum CumulativeProjectResumeError {
    #[error("project-resume store profile is invalid")]
    InvalidProfile,
    #[error("project-resume checkpoint is invalid")]
    InvalidCheckpoint,
    #[error("project-resume chat attachment is invalid")]
    InvalidAttachment,
    #[error("project-resume checkpoint identity or evidence differs")]
    CheckpointMismatch,
    #[error("project-resume idempotency key was reused for different content")]
    IdempotencyConflict,
    #[error("project-resume publication is incomplete")]
    IncompletePublication,
    #[error("project-resume record is invalid")]
    InvalidRecord,
    #[error("project-resume evidence bytes do not match")]
    EvidenceMismatch,
    #[error("project-resume store exceeded its hard bound")]
    LimitExceeded,
    #[error("project-resume store contains an unsafe state object")]
    UnsafeStateObject,
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn digest(label: &str) -> Sha256Digest {
        Sha256Digest::hash(label.as_bytes())
    }

    fn fixture_draft(
        evidence: &EvidenceStore,
    ) -> (CumulativeProjectResumeCheckpointDraft, EvidenceReceipt) {
        let agent = evidence
            .put_bytes(b"settled-agent-session-v1")
            .expect("agent evidence");
        let working_set = evidence
            .put_bytes(b"bounded-working-set-v1")
            .expect("working-set evidence");
        (
            CumulativeProjectResumeCheckpointDraft {
                owner_id: OwnerId::new(),
                project_id: ProjectId::new(),
                workbench_id: WorkbenchId::new(),
                task_id: TaskId::new(),
                source_conversation_id: ConversationId::new(),
                source_message_id: MessageId::new(),
                plan_id: PlanId::new(),
                plan_revision: 1,
                plan_integrity_sha256: digest("plan-v1"),
                node_id: PlanNodeId::new(),
                node_attempt_count: 1,
                workspace_revision: "workspace-v1".into(),
                workspace_state_sha256: digest("workspace-state-v1"),
                project_snapshot_sha256: digest("project-snapshot-v1"),
                project_workspace_revision: digest("project-workspace-v1"),
                agent_session_evidence_sha256: agent.sha256,
                agent_session_revision: 1,
                worker_checkpoint_id: CheckpointId::new(),
                worker_checkpoint_integrity_sha256: digest("worker-v1"),
                current_action_attempt_id: None,
                working_set_evidence_sha256: Some(working_set.sha256),
                working_set_evidence_bytes: Some(working_set.bytes),
                created_at_ms: 1_000,
            },
            working_set,
        )
    }

    #[test]
    fn checkpoint_and_chat_attachment_are_exact_replayable_and_auditable() {
        let root = TempDir::new().expect("root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeProjectResumeStore::open(root.path().join("resume")).expect("store");
        let (mut draft, _) = fixture_draft(&evidence);

        let first = store
            .commit_checkpoint(&evidence, &draft)
            .expect("first checkpoint");
        assert!(!first.replayed);
        let replay = store
            .commit_checkpoint(&evidence, &draft)
            .expect("exact checkpoint replay");
        assert!(replay.replayed);
        assert_eq!(replay.checkpoint, first.checkpoint);

        let next_agent = evidence
            .put_bytes(b"settled-agent-session-v2")
            .expect("next agent evidence");
        draft.agent_session_evidence_sha256 = next_agent.sha256;
        draft.agent_session_revision = 2;
        draft.workspace_revision = "workspace-v2".into();
        draft.workspace_state_sha256 = digest("workspace-state-v2");
        draft.created_at_ms = 2_000;
        let second = store
            .commit_checkpoint(&evidence, &draft)
            .expect("second checkpoint");
        assert_eq!(second.checkpoint.revision, 2);
        assert_eq!(
            second.checkpoint.previous_checkpoint_evidence_sha256,
            Some(first.evidence_sha256)
        );

        let conversation_id = ConversationId::new();
        let request = CumulativeProjectResumeAttachmentRequest {
            owner_id: draft.owner_id,
            idempotency_key: IdempotencyKey::new(),
            conversation_id,
            checkpoint_id: second.checkpoint.checkpoint_id,
            expected_checkpoint_evidence_sha256: second.evidence_sha256,
            attached_at_ms: 2_100,
        };
        let attachment = store.attach(&evidence, &request).expect("attach chat");
        assert!(!attachment.replayed);
        let replayed_attachment = store.attach(&evidence, &request).expect("replay attach");
        assert!(replayed_attachment.replayed);
        assert_eq!(replayed_attachment.attachment, attachment.attachment);
        assert_eq!(
            store
                .current_attachment(&evidence, conversation_id)
                .expect("attachment head")
                .expect("attachment")
                .attachment,
            attachment.attachment
        );

        let integrity = store
            .verify_all(&evidence, draft.owner_id)
            .expect("full verification");
        assert_eq!(integrity.checkpoints, 2);
        assert_eq!(integrity.checkpoint_heads, 1);
        assert_eq!(integrity.attachments, 1);
        assert_eq!(integrity.attachment_heads, 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn interrupted_checkpoint_publication_recovers_to_the_newest_valid_head() {
        let root = TempDir::new().expect("root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeProjectResumeStore::open(root.path().join("resume")).expect("store");
        let (mut draft, _) = fixture_draft(&evidence);
        let first = store
            .commit_checkpoint(&evidence, &draft)
            .expect("first checkpoint");

        let next_agent = evidence
            .put_bytes(b"settled-agent-session-after-crash")
            .expect("next agent evidence");
        draft.agent_session_evidence_sha256 = next_agent.sha256;
        draft.agent_session_revision = 2;
        draft.workspace_revision = "workspace-after-crash".into();
        draft.workspace_state_sha256 = digest("workspace-state-after-crash");
        draft.created_at_ms = 2_000;
        let mut interrupted = CumulativeProjectResumeCheckpoint {
            version: STORE_VERSION,
            checkpoint_id: CheckpointId::new(),
            revision: 2,
            owner_id: draft.owner_id,
            project_id: draft.project_id,
            workbench_id: draft.workbench_id,
            task_id: draft.task_id,
            source_conversation_id: draft.source_conversation_id,
            source_message_id: draft.source_message_id,
            plan_id: draft.plan_id,
            plan_revision: draft.plan_revision,
            plan_integrity_sha256: draft.plan_integrity_sha256,
            node_id: draft.node_id,
            node_attempt_count: draft.node_attempt_count,
            workspace_revision: draft.workspace_revision.clone(),
            workspace_state_sha256: draft.workspace_state_sha256,
            project_snapshot_sha256: draft.project_snapshot_sha256,
            project_workspace_revision: draft.project_workspace_revision,
            agent_session_evidence_sha256: draft.agent_session_evidence_sha256,
            agent_session_revision: draft.agent_session_revision,
            worker_checkpoint_id: draft.worker_checkpoint_id,
            worker_checkpoint_integrity_sha256: draft.worker_checkpoint_integrity_sha256,
            current_action_attempt_id: None,
            working_set_evidence_sha256: draft.working_set_evidence_sha256,
            working_set_evidence_bytes: draft.working_set_evidence_bytes,
            previous_checkpoint_evidence_sha256: Some(first.evidence_sha256),
            created_at_ms: draft.created_at_ms,
            integrity_sha256: zero_digest(),
        };
        interrupted.integrity_sha256 = checkpoint_digest(&interrupted).expect("checkpoint digest");
        validate_checkpoint(&interrupted).expect("valid interrupted checkpoint");
        let retained = evidence
            .put_bytes(&serde_json::to_vec(&interrupted).unwrap())
            .expect("interrupted checkpoint evidence");
        write_staging(
            &store.checkpoint_staging_path(interrupted.checkpoint_id),
            &interrupted,
        )
        .expect("stage checkpoint");
        let mut interrupted_head = CheckpointHead {
            version: STORE_VERSION,
            task_id: draft.task_id,
            revision: interrupted.revision,
            checkpoint_id: interrupted.checkpoint_id,
            checkpoint_evidence_sha256: retained.sha256,
            updated_at_ms: interrupted.created_at_ms,
            integrity_sha256: zero_digest(),
        };
        interrupted_head.integrity_sha256 =
            checkpoint_head_digest(&interrupted_head).expect("head digest");
        write_staging(
            &store.checkpoint_head_staging_path(draft.task_id),
            &interrupted_head,
        )
        .expect("stage head");
        drop(store);

        let recovered =
            CumulativeProjectResumeStore::open(root.path().join("resume")).expect("recover store");
        let current = recovered
            .current_checkpoint(&evidence, draft.task_id)
            .expect("read recovered head")
            .expect("recovered checkpoint");
        assert_eq!(current.checkpoint, interrupted);
        assert_eq!(current.evidence_sha256, retained.sha256);
        let integrity = recovered
            .verify_all(&evidence, draft.owner_id)
            .expect("recovered integrity");
        assert_eq!(integrity.checkpoints, 2);
        assert_eq!(integrity.checkpoint_heads, 1);

        // Exercise the narrower crash window after the immutable record was
        // renamed and synced but before its mutable task head was published.
        let mut record_only = interrupted.clone();
        record_only.checkpoint_id = CheckpointId::new();
        record_only.revision = 3;
        record_only.agent_session_revision = 3;
        record_only.workspace_revision = "workspace-record-only-crash".into();
        record_only.workspace_state_sha256 = digest("workspace-state-record-only-crash");
        record_only.previous_checkpoint_evidence_sha256 = Some(retained.sha256);
        record_only.created_at_ms = 3_000;
        record_only.integrity_sha256 = zero_digest();
        record_only.integrity_sha256 =
            checkpoint_digest(&record_only).expect("record-only checkpoint digest");
        validate_checkpoint(&record_only).expect("valid record-only checkpoint");
        let record_only_evidence = evidence
            .put_bytes(&serde_json::to_vec(&record_only).unwrap())
            .expect("record-only checkpoint evidence");
        write_new_record(
            recovered.root(),
            &recovered.checkpoint_staging_path(record_only.checkpoint_id),
            &recovered.checkpoint_path(record_only.checkpoint_id),
            &record_only,
        )
        .expect("publish record without head");
        drop(recovered);

        let recovered_record_only = CumulativeProjectResumeStore::open(root.path().join("resume"))
            .expect("recover record-only publication");
        let current = recovered_record_only
            .current_checkpoint(&evidence, draft.task_id)
            .expect("read record-only recovered head")
            .expect("record-only recovered checkpoint");
        assert_eq!(current.checkpoint, record_only);
        assert_eq!(current.evidence_sha256, record_only_evidence.sha256);
        let integrity = recovered_record_only
            .verify_all(&evidence, draft.owner_id)
            .expect("record-only recovered integrity");
        assert_eq!(integrity.checkpoints, 3);
        assert_eq!(integrity.checkpoint_heads, 1);
    }
}
