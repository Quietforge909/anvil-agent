use crate::filesystem::{
    FileImportRequest, FileWriteReceipt, FilesystemError, NativeProjectFilesystem, ProjectPath,
};
use local_ai_core::{ActionId, DraftId, Sha256Digest, TaskId};
use local_ai_store::{
    AppendDraft, BeginDraft, DraftRecord, DraftStatus, DraftStore, DraftStoreError,
    DraftStoreOutcome, EvidenceError, EvidenceStore, FinishDraft, RebaseDraft,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftLimits {
    pub max_chunk_bytes: usize,
    pub max_recovered_chunk_bytes: usize,
    pub max_draft_bytes: u64,
    pub max_inspect_bytes: usize,
    pub replay_conflict_prefix_bytes: usize,
}

impl Default for DraftLimits {
    fn default() -> Self {
        Self {
            max_chunk_bytes: 64 * 1024,
            max_recovered_chunk_bytes: 64 * 1024,
            max_draft_bytes: 8 * 1024 * 1024,
            max_inspect_bytes: 16 * 1024,
            replay_conflict_prefix_bytes: 512,
        }
    }
}

impl DraftLimits {
    fn validate(self) -> Result<Self, DraftManagerError> {
        if self.max_chunk_bytes == 0
            || self.max_recovered_chunk_bytes == 0
            || self.max_recovered_chunk_bytes > self.max_chunk_bytes
            || self.max_draft_bytes == 0
            || self.max_inspect_bytes == 0
            || self.replay_conflict_prefix_bytes == 0
            || u64::try_from(self.max_chunk_bytes).unwrap_or(u64::MAX) > self.max_draft_bytes
        {
            return Err(DraftManagerError::InvalidLimits);
        }
        Ok(self)
    }
}

pub trait WorkspaceRevisionProvider {
    fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftMutationReceipt {
    pub draft: DraftRecord,
    pub replayed: bool,
    pub workspace_mutated: bool,
    pub replayed_prefix_bytes_removed: u64,
    pub appended_bytes: u64,
    pub reconciled_after_publication: bool,
    pub file_receipt: Option<FileWriteReceipt>,
    pub recovery: Option<super::DraftRecoveryEvidence>,
    /// Bounded authoritative suffix returned with append so the next turn can
    /// continue or commit without spending a separate model call on inspect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation_tail: Option<DraftInspectionReceipt>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftInspectionReceipt {
    pub draft: DraftRecord,
    pub offset: u64,
    pub returned_bytes: u64,
    pub total_bytes: u64,
    pub has_more: bool,
    pub next_offset: Option<u64>,
    pub content: String,
}

pub struct DraftManager<'a> {
    task_id: TaskId,
    store: &'a mut DraftStore,
    evidence: &'a EvidenceStore,
    filesystem: &'a NativeProjectFilesystem,
    revision_provider: &'a dyn WorkspaceRevisionProvider,
    limits: DraftLimits,
}

impl<'a> DraftManager<'a> {
    pub fn new(
        task_id: TaskId,
        store: &'a mut DraftStore,
        evidence: &'a EvidenceStore,
        filesystem: &'a NativeProjectFilesystem,
        revision_provider: &'a dyn WorkspaceRevisionProvider,
        limits: DraftLimits,
    ) -> Result<Self, DraftManagerError> {
        if !task_id.is_v7() {
            return Err(DraftManagerError::InvalidTask);
        }
        Ok(Self {
            task_id,
            store,
            evidence,
            filesystem,
            revision_provider,
            limits: limits.validate()?,
        })
    }

    #[must_use]
    pub const fn task_id(&self) -> TaskId {
        self.task_id
    }

    #[must_use]
    pub const fn limits(&self) -> DraftLimits {
        self.limits
    }

    #[must_use]
    pub fn filesystem_root(&self) -> &std::path::Path {
        self.filesystem.root()
    }

    pub fn begin(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        path: &ProjectPath,
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        if let Some(replayed) = self.replay(action_id, request_sha256)? {
            return Ok(mutation_receipt(replayed, true));
        }
        let base_workspace_revision = self.revision_provider.current_workspace_revision()?;
        let preimage_sha256 = self.filesystem.current_digest(path)?;
        let outcome = self.store.begin(&BeginDraft {
            task_id: self.task_id,
            path: path.to_string(),
            base_workspace_revision,
            preimage_sha256,
            action_id,
            request_sha256,
            occurred_at_ms,
        })?;
        Ok(mutation_receipt_from_outcome(outcome))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_offset: u64,
        expected_workspace_revision: Sha256Digest,
        content: &str,
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        self.append_mode(
            action_id,
            request_sha256,
            draft_id,
            expected_version,
            expected_offset,
            expected_workspace_revision,
            content,
            occurred_at_ms,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn append_file_write(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_offset: u64,
        expected_workspace_revision: Sha256Digest,
        content: &str,
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        self.append_mode(
            action_id,
            request_sha256,
            draft_id,
            expected_version,
            expected_offset,
            expected_workspace_revision,
            content,
            occurred_at_ms,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_mode(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_offset: u64,
        expected_workspace_revision: Sha256Digest,
        content: &str,
        occurred_at_ms: i64,
        trim_replayed_prefix: bool,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        if let Some(replayed) = self.replay(action_id, request_sha256)? {
            let receipt = mutation_receipt(replayed, true);
            return self.attach_continuation_tail(receipt);
        }
        let record = self.require_task_draft(draft_id)?;
        Self::require_expected_head(
            &record,
            expected_version,
            expected_offset,
            expected_workspace_revision,
        )?;
        let current_revision = self.revision_provider.current_workspace_revision()?;
        if current_revision != record.base_workspace_revision {
            return Err(DraftManagerError::CurrentWorkspaceRevisionChanged {
                expected: record.base_workspace_revision,
                actual: current_revision,
            });
        }
        if content.is_empty() {
            return Err(DraftManagerError::EmptyAppend);
        }
        let maximum_input = usize::try_from(self.limits.max_draft_bytes)
            .unwrap_or(usize::MAX)
            .saturating_add(self.limits.max_chunk_bytes);
        if content.len() > maximum_input {
            return Err(DraftManagerError::AppendTooLarge {
                maximum: maximum_input,
                actual: content.len(),
            });
        }
        let mut existing = self.read_draft_bytes(&record)?;
        let (chunk, replayed_prefix_bytes_removed) = if trim_replayed_prefix {
            self.remove_proven_replay(&existing, content.as_bytes())?
        } else {
            (content.as_bytes(), 0)
        };
        if chunk.is_empty() {
            return Err(DraftManagerError::ReplayHasNoContinuation);
        }
        if chunk.len() > self.limits.max_chunk_bytes {
            return Err(DraftManagerError::AppendTooLarge {
                maximum: self.limits.max_chunk_bytes,
                actual: chunk.len(),
            });
        }
        let chunk_bytes = u64::try_from(chunk.len()).map_err(|_| DraftManagerError::Overflow)?;
        let new_size = record
            .accepted_bytes
            .checked_add(chunk_bytes)
            .ok_or(DraftManagerError::Overflow)?;
        if new_size > self.limits.max_draft_bytes {
            return Err(DraftManagerError::DraftTooLarge {
                maximum: self.limits.max_draft_bytes,
                actual: new_size,
            });
        }
        let evidence = self.evidence.put_bytes(chunk)?;
        existing.extend_from_slice(chunk);
        let content_sha256 = Sha256Digest::hash(&existing);
        let outcome = self.store.append(&AppendDraft {
            draft_id,
            expected_version,
            expected_offset,
            expected_workspace_revision,
            evidence_sha256: evidence.sha256,
            chunk_bytes,
            content_sha256,
            action_id,
            request_sha256,
            occurred_at_ms,
        })?;
        let replayed = outcome.replayed();
        let mut receipt = mutation_receipt_from_outcome(outcome);
        receipt.replayed_prefix_bytes_removed =
            u64::try_from(replayed_prefix_bytes_removed).unwrap_or(u64::MAX);
        receipt.appended_bytes = if replayed { 0 } else { chunk_bytes };
        self.attach_continuation_tail(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn rebase(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        if let Some(replayed) = self.replay(action_id, request_sha256)? {
            return Ok(mutation_receipt(replayed, true));
        }
        let record = self.require_task_draft(draft_id)?;
        Self::require_expected_head(
            &record,
            expected_version,
            record.accepted_bytes,
            expected_workspace_revision,
        )?;
        self.require_target_preimage(&record)?;
        let new_workspace_revision = self.revision_provider.current_workspace_revision()?;
        if new_workspace_revision == record.base_workspace_revision {
            return Err(DraftManagerError::AlreadyCurrent);
        }
        let outcome = self.store.rebase(&RebaseDraft {
            draft_id,
            expected_version,
            expected_workspace_revision,
            new_workspace_revision,
            action_id,
            request_sha256,
            occurred_at_ms,
        })?;
        Ok(mutation_receipt_from_outcome(outcome))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        self.commit_with_prepared_revision(
            action_id,
            request_sha256,
            draft_id,
            expected_version,
            expected_workspace_revision,
            occurred_at_ms,
            None,
            false,
        )
    }

    /// Reconcile an interrupted commit only when the complete destination is
    /// already the exact retained draft. This path never publishes bytes.
    ///
    /// It is deliberately separate from [`Self::commit`]: a controller may
    /// call it for a `requires_reconciliation` action without turning an
    /// absent or ambiguous prior effect into a new filesystem mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_commit(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        self.reconcile_commit_mode(
            action_id,
            request_sha256,
            draft_id,
            expected_version,
            expected_workspace_revision,
            occurred_at_ms,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconcile_file_write_or_legacy(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
        allow_empty: bool,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        self.reconcile_commit_mode(
            action_id,
            request_sha256,
            draft_id,
            expected_version,
            expected_workspace_revision,
            occurred_at_ms,
            allow_empty,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_commit_mode(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
        allow_empty: bool,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        if let Some(event) = self.store.event_by_action(action_id)? {
            if event.request_sha256 != request_sha256 {
                return Err(DraftManagerError::ActionConflict(action_id));
            }
            self.require_record_task(&event.record)?;
            self.require_exact_published_target(&event.record)?;
            let mut receipt = mutation_receipt(event.record, true);
            receipt.reconciled_after_publication = true;
            return Ok(receipt);
        }

        let record = self.require_task_draft(draft_id)?;
        Self::require_expected_head(
            &record,
            expected_version,
            record.accepted_bytes,
            expected_workspace_revision,
        )?;
        if record.accepted_bytes == 0 && !allow_empty {
            return Err(DraftManagerError::EmptyCommit);
        }
        self.read_draft_bytes(&record)?;
        self.require_exact_published_target(&record)?;
        let finish = FinishDraft {
            draft_id,
            expected_version,
            expected_workspace_revision,
            status: DraftStatus::Committed,
            action_id,
            request_sha256,
            occurred_at_ms,
        };
        let outcome = if allow_empty {
            self.store.finish_file_write(&finish)?
        } else {
            self.store.finish(&finish)?
        };
        let replayed = outcome.replayed();
        let mut receipt = mutation_receipt_from_outcome(outcome);
        receipt.reconciled_after_publication = !replayed;
        Ok(receipt)
    }

    /// Complete a commit after the project catalog has created an exact
    /// mutation ticket and intentionally marked shared context stale.
    ///
    /// The supplied revision comes only from that retained ticket; callers in
    /// this crate must not synthesize it from model or request input.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_after_project_mutation_prepared(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
        prepared_workspace_revision: Sha256Digest,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        self.commit_with_prepared_revision(
            action_id,
            request_sha256,
            draft_id,
            expected_version,
            expected_workspace_revision,
            occurred_at_ms,
            Some(prepared_workspace_revision),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_with_prepared_revision(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
        prepared_workspace_revision: Option<Sha256Digest>,
        allow_empty: bool,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        if let Some(replayed) = self.replay(action_id, request_sha256)? {
            return Ok(mutation_receipt(replayed, true));
        }
        let record = self.require_task_draft(draft_id)?;
        Self::require_expected_head(
            &record,
            expected_version,
            record.accepted_bytes,
            expected_workspace_revision,
        )?;
        if record.accepted_bytes == 0 && !allow_empty {
            return Err(DraftManagerError::EmptyCommit);
        }
        let bytes = self.read_draft_bytes(&record)?;
        let path = ProjectPath::parse(record.path.clone())?;
        let current = self.filesystem.read_text(&path);
        let already_published = current.as_ref().is_ok_and(|read| {
            read.sha256 == record.content_sha256 && read.bytes == record.accepted_bytes
        });
        let (workspace_mutated, reconciled_after_publication, file_receipt) = if already_published {
            (false, true, None)
        } else {
            let current_revision = if let Some(prepared) = prepared_workspace_revision {
                prepared
            } else {
                self.revision_provider.current_workspace_revision()?
            };
            // A catalog-prepared ticket attests to the refreshed workspace.
            // Shared-project changes outside this target must not invalidate
            // the draft. Target preimage and atomic import checks remain below.
            if prepared_workspace_revision.is_none()
                && current_revision != record.base_workspace_revision {
                return Err(DraftManagerError::CurrentWorkspaceRevisionChanged {
                    expected: record.base_workspace_revision,
                    actual: current_revision,
                });
            }
            self.require_target_preimage(&record)?;
            let receipt = self.filesystem.import_file(
                &FileImportRequest {
                    operation_id: action_id,
                    path,
                    expected_sha256: record.preimage_sha256,
                    source_sha256: record.content_sha256,
                    source_bytes: record.accepted_bytes,
                },
                bytes.as_slice(),
            )?;
            (true, false, Some(receipt))
        };
        let finish = FinishDraft {
            draft_id,
            expected_version,
            expected_workspace_revision,
            status: DraftStatus::Committed,
            action_id,
            request_sha256,
            occurred_at_ms,
        };
        let outcome = if allow_empty {
            self.store.finish_file_write(&finish)?
        } else {
            self.store.finish(&finish)?
        };
        let replayed = outcome.replayed();
        let mut receipt = mutation_receipt_from_outcome(outcome);
        receipt.workspace_mutated = !replayed && workspace_mutated;
        receipt.reconciled_after_publication = !replayed && reconciled_after_publication;
        receipt.file_receipt = (!replayed).then_some(file_receipt).flatten();
        Ok(receipt)
    }

    pub fn abandon(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        if let Some(replayed) = self.replay(action_id, request_sha256)? {
            return Ok(mutation_receipt(replayed, true));
        }
        let record = self.require_task_draft(draft_id)?;
        Self::require_expected_head(
            &record,
            expected_version,
            record.accepted_bytes,
            expected_workspace_revision,
        )?;
        let outcome = self.store.finish(&FinishDraft {
            draft_id,
            expected_version,
            expected_workspace_revision,
            status: DraftStatus::Abandoned,
            action_id,
            request_sha256,
            occurred_at_ms,
        })?;
        Ok(mutation_receipt_from_outcome(outcome))
    }

    /// Read retained draft text scoped to this task; does not rebase or publish.
    pub fn read_text_for_tool(&self,id:DraftId)->Result<(DraftRecord,String),DraftManagerError>{
        let record=self.require_task_draft(id)?;
        let bytes=self.read_draft_bytes(&record)?;
        let text=String::from_utf8(bytes).map_err(|_|DraftManagerError::CorruptUtf8Draft)?;
        Ok((record,text))
    }

    pub fn inspect(
        &self,
        draft_id: DraftId,
        offset: u64,
        limit_bytes: usize,
    ) -> Result<DraftInspectionReceipt, DraftManagerError> {
        if limit_bytes == 0 || limit_bytes > self.limits.max_inspect_bytes {
            return Err(DraftManagerError::InspectLimit {
                maximum: self.limits.max_inspect_bytes,
                actual: limit_bytes,
            });
        }
        let record = self.require_task_draft(draft_id)?;
        let bytes = self.read_draft_bytes(&record)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| DraftManagerError::CorruptUtf8Draft)?;
        let start = usize::try_from(offset).map_err(|_| DraftManagerError::InvalidInspectRange)?;
        if start > text.len() || !text.is_char_boundary(start) {
            return Err(DraftManagerError::InvalidInspectRange);
        }
        let mut end = start.saturating_add(limit_bytes).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        if end == start && start < text.len() {
            return Err(DraftManagerError::InvalidInspectRange);
        }
        let has_more = end < text.len();
        Ok(DraftInspectionReceipt {
            draft: record,
            offset,
            returned_bytes: u64::try_from(end.saturating_sub(start)).unwrap_or(u64::MAX),
            total_bytes: u64::try_from(text.len()).unwrap_or(u64::MAX),
            has_more,
            next_offset: has_more.then(|| u64::try_from(end).unwrap_or(u64::MAX)),
            content: text[start..end].to_owned(),
        })
    }

    fn attach_continuation_tail(
        &self,
        mut receipt: DraftMutationReceipt,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        let bytes = self.read_draft_bytes(&receipt.draft)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| DraftManagerError::CorruptUtf8Draft)?;
        let limit = self.limits.max_inspect_bytes.min(2_048);
        let mut start = text.len().saturating_sub(limit);
        while start < text.len() && !text.is_char_boundary(start) {
            start = start.saturating_add(1);
        }
        receipt.continuation_tail = Some(self.inspect(
            receipt.draft.draft_id,
            u64::try_from(start).map_err(|_| DraftManagerError::Overflow)?,
            limit,
        )?);
        Ok(receipt)
    }

    pub fn open_drafts(&self) -> Result<Vec<DraftRecord>, DraftManagerError> {
        self.store.open_for_task(self.task_id).map_err(Into::into)
    }

    /// Native task scope is retained when presenting short model references.
    pub fn retained_drafts(&self) -> Result<Vec<DraftRecord>, DraftManagerError> {
        self.store.for_task(self.task_id, false).map_err(Into::into)
    }

    /// Read the complete UTF-8 content of one task-scoped open draft for a
    /// controller-owned execution overlay. This is read-only and retains the
    /// same content digest, chunk ordering, and maximum-size checks as commit.
    pub fn read_open_draft_text(&self, draft_id: DraftId) -> Result<String, DraftManagerError> {
        let record = self.require_task_draft(draft_id)?;
        if record.status != DraftStatus::Open {
            return Err(DraftManagerError::DraftClosed(draft_id));
        }
        self.read_task_draft_text(draft_id)
    }

    /// Read retained UTF-8 draft bytes regardless of whether publication has
    /// already closed the draft. Controller reconciliation uses this to rerun
    /// deterministic pre-publication guards against the exact retained bytes
    /// without replaying a filesystem mutation.
    pub fn read_task_draft_text(&self, draft_id: DraftId) -> Result<String, DraftManagerError> {
        let record = self.require_task_draft(draft_id)?;
        let bytes = self.read_draft_bytes(&record)?;
        String::from_utf8(bytes).map_err(|_| DraftManagerError::CorruptUtf8Draft)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_file_write_or_legacy(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
        allow_empty: bool,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        self.commit_with_prepared_revision(
            action_id,
            request_sha256,
            draft_id,
            expected_version,
            expected_workspace_revision,
            occurred_at_ms,
            None,
            allow_empty,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_file_write_or_legacy_after_prepared(
        &mut self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        draft_id: DraftId,
        expected_version: u64,
        expected_workspace_revision: Sha256Digest,
        occurred_at_ms: i64,
        prepared_workspace_revision: Sha256Digest,
        allow_empty: bool,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        if !allow_empty {
            return self.commit_after_project_mutation_prepared(
                action_id,
                request_sha256,
                draft_id,
                expected_version,
                expected_workspace_revision,
                occurred_at_ms,
                prepared_workspace_revision,
            );
        }
        self.commit_with_prepared_revision(
            action_id,
            request_sha256,
            draft_id,
            expected_version,
            expected_workspace_revision,
            occurred_at_ms,
            Some(prepared_workspace_revision),
            allow_empty,
        )
    }

    pub(crate) fn file_write_event(
        &self,
        action: ActionId,
    ) -> Result<Option<local_ai_store::DraftEventReplay>, DraftManagerError> {
        self.store.event_by_action(action).map_err(Into::into)
    }

    pub(crate) fn verify_file_write_publication(
        &self,
        record: &DraftRecord,
    ) -> Result<(), DraftManagerError> {
        self.require_record_task(record)?;
        self.require_exact_published_target(record)
    }

    pub(crate) fn file_write_read(
        &self,
        path: &ProjectPath,
    ) -> Result<crate::filesystem::FileRead, DraftManagerError> {
        self.filesystem.read_text(path).map_err(Into::into)
    }

    pub(crate) fn file_write_siblings(
        &self,
        path: &ProjectPath,
    ) -> Result<Vec<crate::filesystem::FileEntry>, DraftManagerError> {
        let parent = path
            .as_str()
            .rsplit_once('/')
            .map(|(parent, _)| ProjectPath::parse(parent.to_owned()))
            .transpose()?;
        match self.filesystem.list(parent.as_ref()) {
            Ok(items) => Ok(items),
            Err(FilesystemError::NotFound) => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn draft_record(&self, draft_id: DraftId) -> Result<DraftRecord, DraftManagerError> {
        self.require_task_draft(draft_id)
    }

    pub(crate) fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError> {
        self.revision_provider.current_workspace_revision()
    }

    pub(crate) fn read_draft_bytes(
        &self,
        record: &DraftRecord,
    ) -> Result<Vec<u8>, DraftManagerError> {
        self.require_record_task(record)?;
        if record.accepted_bytes > self.limits.max_draft_bytes {
            return Err(DraftManagerError::DraftTooLarge {
                maximum: self.limits.max_draft_bytes,
                actual: record.accepted_bytes,
            });
        }
        let chunks = self.store.chunks(record.draft_id)?;
        if chunks.len() != usize::try_from(record.append_count).unwrap_or(usize::MAX) {
            return Err(DraftManagerError::CorruptChunkSequence);
        }
        let capacity =
            usize::try_from(record.accepted_bytes).map_err(|_| DraftManagerError::Overflow)?;
        let mut bytes = Vec::with_capacity(capacity);
        for (expected_ordinal, chunk) in chunks.iter().enumerate() {
            if chunk.draft_id != record.draft_id
                || usize::try_from(chunk.ordinal).unwrap_or(usize::MAX) != expected_ordinal
                || chunk.start_offset != u64::try_from(bytes.len()).unwrap_or(u64::MAX)
            {
                return Err(DraftManagerError::CorruptChunkSequence);
            }
            let chunk_bytes = self.evidence.read_verified(
                chunk.evidence_sha256,
                chunk.byte_count,
                u64::try_from(self.limits.max_chunk_bytes).unwrap_or(u64::MAX),
            )?;
            bytes.extend_from_slice(&chunk_bytes);
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > self.limits.max_draft_bytes {
                return Err(DraftManagerError::DraftTooLarge {
                    maximum: self.limits.max_draft_bytes,
                    actual: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                });
            }
        }
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != record.accepted_bytes {
            return Err(DraftManagerError::CorruptChunkSequence);
        }
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        if Sha256Digest::from_bytes(hasher.finalize().into()) != record.content_sha256 {
            return Err(DraftManagerError::CorruptContentDigest);
        }
        Ok(bytes)
    }

    fn replay(
        &self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
    ) -> Result<Option<DraftRecord>, DraftManagerError> {
        let Some(event) = self.store.event_by_action(action_id)? else {
            return Ok(None);
        };
        if event.request_sha256 != request_sha256 {
            return Err(DraftManagerError::ActionConflict(action_id));
        }
        self.require_record_task(&event.record)?;
        Ok(Some(event.record))
    }

    fn require_task_draft(&self, draft_id: DraftId) -> Result<DraftRecord, DraftManagerError> {
        let record = self
            .store
            .get(draft_id)?
            .ok_or(DraftManagerError::UnknownDraft(draft_id))?;
        self.require_record_task(&record)?;
        Ok(record)
    }

    fn require_record_task(&self, record: &DraftRecord) -> Result<(), DraftManagerError> {
        if record.task_id != self.task_id {
            return Err(DraftManagerError::ForeignTaskDraft(record.draft_id));
        }
        Ok(())
    }

    fn require_expected_head(
        record: &DraftRecord,
        expected_version: u64,
        expected_offset: u64,
        expected_workspace_revision: Sha256Digest,
    ) -> Result<(), DraftManagerError> {
        if record.status != DraftStatus::Open {
            return Err(DraftManagerError::DraftClosed(record.draft_id));
        }
        if record.version != expected_version {
            return Err(DraftManagerError::StaleVersion {
                expected: record.version,
                actual: expected_version,
            });
        }
        if record.accepted_bytes != expected_offset {
            return Err(DraftManagerError::StaleOffset {
                expected: record.accepted_bytes,
                actual: expected_offset,
            });
        }
        if record.base_workspace_revision != expected_workspace_revision {
            return Err(DraftManagerError::StaleWorkspaceRevision {
                expected: record.base_workspace_revision,
                actual: expected_workspace_revision,
            });
        }
        Ok(())
    }

    fn require_target_preimage(&self, record: &DraftRecord) -> Result<(), DraftManagerError> {
        let path = ProjectPath::parse(record.path.clone())?;
        let current = self.filesystem.current_digest(&path)?;
        if current != record.preimage_sha256 {
            return Err(DraftManagerError::TargetPreimageChanged {
                expected: record.preimage_sha256,
                actual: current,
            });
        }
        Ok(())
    }

    fn require_exact_published_target(
        &self,
        record: &DraftRecord,
    ) -> Result<(), DraftManagerError> {
        let path = ProjectPath::parse(record.path.clone())?;
        let current = self.filesystem.read_text(&path)?;
        if current.sha256 != record.content_sha256 || current.bytes != record.accepted_bytes {
            return Err(DraftManagerError::CommitPublicationMismatch {
                expected_sha256: record.content_sha256,
                expected_bytes: record.accepted_bytes,
                actual_sha256: current.sha256,
                actual_bytes: current.bytes,
            });
        }
        Ok(())
    }

    fn remove_proven_replay<'b>(
        &self,
        existing: &[u8],
        supplied: &'b [u8],
    ) -> Result<(&'b [u8], usize), DraftManagerError> {
        if existing.is_empty() {
            return Ok((supplied, 0));
        }
        if supplied.starts_with(existing) {
            return Ok((&supplied[existing.len()..], existing.len()));
        }
        if existing.starts_with(supplied) {
            return Err(DraftManagerError::ReplaySubset);
        }
        let common = common_prefix_bytes(existing, supplied);
        if common >= self.limits.replay_conflict_prefix_bytes {
            return Err(DraftManagerError::DivergentReplay {
                matching_prefix_bytes: common,
            });
        }
        Ok((supplied, 0))
    }
}

fn mutation_receipt(record: DraftRecord, replayed: bool) -> DraftMutationReceipt {
    DraftMutationReceipt {
        draft: record,
        replayed,
        workspace_mutated: false,
        replayed_prefix_bytes_removed: 0,
        appended_bytes: 0,
        reconciled_after_publication: false,
        file_receipt: None,
        recovery: None,
        continuation_tail: None,
    }
}

fn mutation_receipt_from_outcome(outcome: DraftStoreOutcome) -> DraftMutationReceipt {
    match outcome {
        DraftStoreOutcome::Applied(record) => mutation_receipt(record, false),
        DraftStoreOutcome::Replayed(record) => mutation_receipt(record, true),
    }
}

fn common_prefix_bytes(left: &[u8], right: &[u8]) -> usize {
    left.iter()
        .zip(right)
        .take_while(|(left, right)| left == right)
        .count()
}

#[derive(Debug, Error)]
pub enum DraftManagerError {
    #[error("draft limits are invalid")]
    InvalidLimits,
    #[error("task identity is invalid")]
    InvalidTask,
    #[error("workspace revision is unavailable: {0}")]
    WorkspaceRevisionUnavailable(String),
    #[error("draft action {0} was reused for a different request")]
    ActionConflict(ActionId),
    #[error("draft {0} is unknown")]
    UnknownDraft(DraftId),
    #[error("draft {0} belongs to a different task")]
    ForeignTaskDraft(DraftId),
    #[error("draft {0} is no longer open")]
    DraftClosed(DraftId),
    #[error("draft version changed: expected current {expected}, supplied {actual}")]
    StaleVersion { expected: u64, actual: u64 },
    #[error("draft offset changed: expected current {expected}, supplied {actual}")]
    StaleOffset { expected: u64, actual: u64 },
    #[error("draft workspace revision changed: expected {expected}, supplied {actual}")]
    StaleWorkspaceRevision {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("current workspace revision changed: expected {expected}, observed {actual}")]
    CurrentWorkspaceRevisionChanged {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("draft already targets the current workspace revision; continue appending or commit")]
    AlreadyCurrent,
    #[error("draft append is empty")]
    EmptyAppend,
    #[error("draft append is {actual} bytes, exceeding the {maximum}-byte limit")]
    AppendTooLarge { maximum: usize, actual: usize },
    #[error("draft would be {actual} bytes, exceeding the {maximum}-byte limit")]
    DraftTooLarge { maximum: u64, actual: u64 },
    #[error("the supplied content is only a replayed subset of the accepted draft")]
    ReplaySubset,
    #[error(
        "the supplied content replays {matching_prefix_bytes} bytes but diverges before the accepted offset"
    )]
    DivergentReplay { matching_prefix_bytes: usize },
    #[error("the exact replay contained no new continuation bytes")]
    ReplayHasNoContinuation,
    #[error("truncated draft recovery requires an output-limit finish reason")]
    RecoveryRequiresOutputLimit,
    #[error("truncated draft recovery requires exactly one provider-native tool call")]
    RecoveryRequiresOneToolCall,
    #[error("truncated recovery is permitted only for draft.append")]
    RecoveryWrongTool,
    #[error("truncated tool-argument bytes do not match their adapter digest and length")]
    RecoveryFragmentIdentityMismatch,
    #[error("truncated tool arguments do not contain one recoverable top-level content prefix")]
    UnrecoverableArguments,
    #[error("a missing draft identity is ambiguous for the current task and revision")]
    AmbiguousRecoveryDraft,
    #[error("an unmatched continuation at nonzero offset requires an explicit exact offset")]
    AmbiguousRecoveryContinuation,
    #[error("draft chunk sequence is missing, overlapping, or noncontiguous")]
    CorruptChunkSequence,
    #[error("draft cumulative digest does not match its accepted chunks")]
    CorruptContentDigest,
    #[error("draft bytes are no longer valid UTF-8")]
    CorruptUtf8Draft,
    #[error("draft inspect limit is {actual} bytes; maximum is {maximum}")]
    InspectLimit { maximum: usize, actual: usize },
    #[error("draft inspect range is outside a UTF-8 boundary")]
    InvalidInspectRange,
    #[error("draft target preimage changed: expected {expected:?}, observed {actual:?}")]
    TargetPreimageChanged {
        expected: Option<Sha256Digest>,
        actual: Option<Sha256Digest>,
    },
    #[error("an empty draft cannot be committed")]
    EmptyCommit,
    #[error(
        "published draft target mismatch: expected {expected_bytes} bytes at {expected_sha256}, observed {actual_bytes} bytes at {actual_sha256}"
    )]
    CommitPublicationMismatch {
        expected_sha256: Sha256Digest,
        expected_bytes: u64,
        actual_sha256: Sha256Digest,
        actual_bytes: u64,
    },
    #[error("draft length or offset overflowed the controller representation")]
    Overflow,
    #[error(transparent)]
    Store(#[from] DraftStoreError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Filesystem(#[from] FilesystemError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
