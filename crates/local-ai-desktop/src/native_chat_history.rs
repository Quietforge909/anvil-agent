//! Read-only visible chat transcript from verified Core/evidence projections.
//! Compaction never removes transcript rows; paging scans a bounded raw window.
use crate::{
    cumulative_goal_control::{GoalCallIdentity, GoalControlStore, GoalFinishScope},
    owner_ui_registry::CoreBinding,
};
use local_ai_core::{
    BranchId, ContentPart, ConversationId, MessageId, ModelIdentity, ModelResponse, ModelRole,
    ModelTurnId, Sha256Digest,
};
use local_ai_memory::{
    MessageRecord, MessageRole, MessageWindowAnchor, ModelTurnOutcome, ModelTurnStatus,
    ReadOnlyMemoryView,
};
use local_ai_store::EvidenceStore;
use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};
const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PAGE_TEXT_BYTES: usize = 64 * 1024 * 1024;
#[derive(Debug, thiserror::Error)]
pub enum NativeChatHistoryError {
    #[error("Native chat history binding or retained reply is invalid: {0}")]
    Invalid(&'static str),
    #[error("Native chat history response/page exceeds its explicit byte bound")]
    TooLarge,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Memory(#[from] local_ai_memory::MemoryStoreError),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Goal(#[from] crate::cumulative_goal_control::GoalControlError),
    #[error(transparent)]
    Platform(#[from] crate::platform::CumulativePlatformError),
}
type Result<T> = std::result::Result<T, NativeChatHistoryError>;
#[derive(Clone, Debug, Serialize)]
pub struct NativeChatMessage {
    pub id: MessageId,
    pub role: &'static str,
    pub text: String,
    pub position: u64,
    pub created_ms: i64,
}
#[derive(Clone, Debug, Serialize)]
pub struct NativeChatRawCursor {
    pub first_message_id: Option<MessageId>,
    pub last_message_id: Option<MessageId>,
    pub first_position: u64,
    pub total_records: u64,
    pub scanned_records: usize,
}
#[derive(Clone, Debug, Serialize)]
pub struct NativeChatHistoryPage {
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub messages: Vec<NativeChatMessage>,
    pub has_older: bool,
    pub has_newer: bool,
    pub raw_cursor: NativeChatRawCursor,
    pub skipped_internal_records: usize,
    pub skipped_empty_assistant_records: usize,
    #[serde(skip)]
    pub(crate) media_anchors: Vec<(ModelTurnId,u64,i64)>,
}
pub struct NativeChatHistory {
    view: ReadOnlyMemoryView,
    evidence: EvidenceStore,
    core_root: PathBuf,
    binding: CoreBinding,
}
impl NativeChatHistory {
    /// Caller supplies the registry-derived private Core root, never a request path.
    pub fn open(core_root: &Path, binding: &CoreBinding, evidence: &EvidenceStore) -> Result<Self> {
        if !core_root.is_absolute()
            || !local_ai_host::is_canonical_path(core_root)?
            || !local_ai_host::private_fs::is_owner_private(core_root)?
            || evidence.root().canonicalize()? != core_root.join("evidence").canonicalize()?
        {
            return Err(NativeChatHistoryError::Invalid("Core/evidence custody"));
        }
        let view = ReadOnlyMemoryView::open(&core_root.join("memory.db"), Duration::from_secs(5))?;
        let conversation = view.conversation(binding.conversation_id)?;
        if conversation.scope.conversation_id != Some(binding.conversation_id)
            || conversation.scope.project_id != binding.source_project_id
        {
            return Err(NativeChatHistoryError::Invalid(
                "registered conversation/project",
            ));
        }
        if let Some(session) = &binding.session {
            let active = view.active_goal_plan(session.task_id)?;
            if session.owner_id != conversation.scope.owner_id
                || active.goal.owner_id != session.owner_id
                || active.goal.conversation_id != binding.conversation_id
            {
                return Err(NativeChatHistoryError::Invalid(
                    "registered session conversation",
                ));
            }
        }
        Ok(Self {
            view,
            evidence: evidence.clone(),
            core_root: core_root.to_path_buf(),
            binding: binding.clone(),
        })
    }
    /// The active task owns its source branch. Initial metadata is used only
    /// before this chat has any bound task; corrupt task state never falls back.
    pub fn preferred_branch_id(&self) -> Result<BranchId> {
        let Some(session) = &self.binding.session else {
            return self.initial_branch_id();
        };
        let active = self.view.active_goal_plan(session.task_id)?;
        let source = self.view.message(active.goal.source_message_id)?;
        if active.goal.owner_id != session.owner_id
            || active.goal.conversation_id != self.binding.conversation_id
            || source.conversation_id != self.binding.conversation_id
            || source.role != MessageRole::Owner
        {
            return Err(NativeChatHistoryError::Invalid("active task source branch"));
        }
        // Also prove this source is visible within that exact branch lineage.
        self.view.window(
            self.binding.conversation_id,
            source.branch_id,
            MessageWindowAnchor::At(source.message_id),
            1,
        )?;
        Ok(source.branch_id)
    }
    pub fn initial_branch_id(&self) -> Result<BranchId> {
        Ok(self
            .view
            .conversation(self.binding.conversation_id)?
            .initial_branch_id)
    }
    /// Export the selected retained branch, including history hidden by UI
    /// paging or compaction. Internal/tool records and private thinking use the
    /// same verified public projection as chat reads. Bounds fail explicitly;
    /// a shortened document is never returned as a complete transcript.
    pub fn transcript_markdown(&self, title: &str, maximum_bytes: usize) -> Result<Vec<u8>> {
        let branch = self.preferred_branch_id()?;
        let mut anchor = MessageWindowAnchor::Latest;
        let mut pages = Vec::new();
        let mut size = title.len().saturating_add(4);
        let mut scanned = 0usize;
        let mut previous_position = u64::MAX;
        loop {
            let page = self.page(branch, anchor, 200)?;
            scanned = scanned
                .checked_add(page.raw_cursor.scanned_records)
                .ok_or(NativeChatHistoryError::TooLarge)?;
            if scanned > 1_000_000 {
                return Err(NativeChatHistoryError::TooLarge);
            }
            for message in &page.messages {
                size = size
                    .checked_add(message.text.len())
                    .and_then(|n| n.checked_add(20))
                    .ok_or(NativeChatHistoryError::TooLarge)?;
            }
            if size > maximum_bytes {
                return Err(NativeChatHistoryError::TooLarge);
            }
            let older = page.has_older;
            let position = page.raw_cursor.first_position;
            let first = page.raw_cursor.first_message_id;
            pages.push(page.messages);
            if !older {
                break;
            }
            if position >= previous_position {
                return Err(NativeChatHistoryError::Invalid(
                    "transcript cursor did not advance",
                ));
            }
            previous_position = position;
            anchor = MessageWindowAnchor::Before(
                first.ok_or(NativeChatHistoryError::Invalid("transcript cursor missing"))?,
            );
        }
        let mut text = format!("# {title}\n\n");
        for messages in pages.into_iter().rev() {
            for message in messages {
                let role = if message.role == "user" {
                    "You"
                } else {
                    "Assistant"
                };
                text.push_str(&format!("## {role}\n\n{}\n\n", message.text));
            }
        }
        if text.len() > maximum_bytes {
            return Err(NativeChatHistoryError::TooLarge);
        }
        Ok(text.into_bytes())
    }
    pub fn page(
        &self,
        branch: BranchId,
        anchor: MessageWindowAnchor,
        limit: u32,
    ) -> Result<NativeChatHistoryPage> {
        let window = self
            .view
            .window(self.binding.conversation_id, branch, anchor, limit)?;
        let mut page = NativeChatHistoryPage {
            conversation_id: self.binding.conversation_id,
            branch_id: branch,
            messages: vec![],
            has_older: window.has_older,
            has_newer: window.has_newer,
            raw_cursor: NativeChatRawCursor {
                first_message_id: window.messages.first().map(|row| row.message_id),
                last_message_id: window.messages.last().map(|row| row.message_id),
                first_position: window.first_position,
                total_records: window.total_records,
                scanned_records: window.messages.len(),
            },
            skipped_internal_records: 0,
            skipped_empty_assistant_records: 0,
            media_anchors: vec![],
        };
        let mut text_bytes = 0usize;
        for (offset, row) in window.messages.iter().enumerate() {
            let (role, text) = match row.role {
                MessageRole::Owner => ("user", row.content.clone()),
                MessageRole::Assistant => {
                    let text = self.assistant_text(row)?;
                    let turn:ModelTurnId=serde_json::from_value(serde_json::from_str::<serde_json::Value>(&row.content)?["model_turn_id"].clone())?;
                    page.media_anchors.push((turn,window.first_position.checked_add(offset as u64).ok_or(NativeChatHistoryError::TooLarge)?,row.occurred_at_ms));
                    if text.is_empty() {
                        page.skipped_empty_assistant_records += 1;
                        continue;
                    }
                    ("assistant", text)
                }
                MessageRole::Tool | MessageRole::Controller => {
                    page.skipped_internal_records += 1;
                    continue;
                }
            };
            text_bytes = text_bytes
                .checked_add(text.len())
                .ok_or(NativeChatHistoryError::TooLarge)?;
            if text_bytes > MAX_PAGE_TEXT_BYTES {
                return Err(NativeChatHistoryError::TooLarge);
            }
            page.messages.push(NativeChatMessage {
                id: row.message_id,
                role,
                text,
                position: window
                    .first_position
                    .checked_add(offset as u64)
                    .ok_or(NativeChatHistoryError::TooLarge)?,
                created_ms: row.occurred_at_ms,
            });
        }
        Ok(page)
    }
    /// Resolve only a genuinely settled response to this exact native request.
    /// Provider completion IDs and text equality never become Core message IDs.
    pub(crate) fn settled_message_for_request(&self,request:MessageId)->Result<Option<MessageId>> {
        let branch=self.preferred_branch_id()?;
        let page=self.view.window(self.binding.conversation_id,branch,MessageWindowAnchor::Latest,64)?;
        for row in page.messages.iter().rev().filter(|row|row.role==MessageRole::Assistant){
            self.assistant_text(row)?;
            let envelope:serde_json::Value=serde_json::from_str(&row.content)?;
            let turn:ModelTurnId=serde_json::from_value(envelope["model_turn_id"].clone())?;
            let bound=self.view.bound_model_turn_by_id(turn,&self.evidence)?.ok_or(NativeChatHistoryError::Invalid("missing settled model binding"))?;
            if bound.binding.request_id==request{return Ok(Some(row.message_id));}
        }Ok(None)
    }
    fn read_object<T: serde::de::DeserializeOwned>(&self, sha: Sha256Digest) -> Result<T> {
        let bytes = std::fs::symlink_metadata(self.evidence.object_path(sha))?.len();
        if bytes > MAX_RESPONSE_BYTES {
            return Err(NativeChatHistoryError::TooLarge);
        }
        Ok(serde_json::from_slice(&self.evidence.read_verified(
            sha,
            bytes,
            MAX_RESPONSE_BYTES,
        )?)?)
    }
    fn assistant_text(&self, row: &MessageRecord) -> Result<String> {
        let envelope: serde_json::Value = serde_json::from_str(&row.content)?;
        if envelope["kind"] != "settled_model_response" {
            return Err(NativeChatHistoryError::Invalid("unverified assistant row"));
        }
        let turn: ModelTurnId = serde_json::from_value(envelope["model_turn_id"].clone())?;
        let sha: Sha256Digest = serde_json::from_value(envelope["model_response_sha256"].clone())?;
        let bound = self
            .view
            .bound_model_turn_by_id(turn, &self.evidence)?
            .ok_or(NativeChatHistoryError::Invalid(
                "missing settled model binding",
            ))?;
        let conversation = bound
            .binding
            .conversation
            .ok_or(NativeChatHistoryError::Invalid(
                "missing model conversation",
            ))?;
        if row.message_id.as_uuid() != turn.as_uuid()
            || conversation.conversation_id != row.conversation_id
            || conversation.branch_id != row.branch_id
            || row.parent_message_id != Some(conversation.source_message_id)
            || bound.head.status != ModelTurnStatus::Completed
            || bound.head.outcome != Some(ModelTurnOutcome::Completed)
            || bound.head.result_sha256 != Some(sha)
        {
            return Err(NativeChatHistoryError::Invalid(
                "assistant/model settlement mismatch",
            ));
        }
        let response: ModelResponse = self.read_object(sha)?;
        let identity: ModelIdentity = self.read_object(bound.binding.model_identity_sha256)?;
        if response.request_id != bound.binding.request_id
            || response.model != identity
            || response.message.role != ModelRole::Assistant
        {
            return Err(NativeChatHistoryError::Invalid(
                "response/model identity mismatch",
            ));
        }
        let mut text = response
            .message
            .content
            .iter()
            .filter_map(|part| match part {
                ContentPart::Text(text) => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        // Tool-call arguments are never a displayed completion claim. Only the
        // exact committed goal result and its hash-bound history can add a report.
        for call in &response.message.tool_calls {
            if !matches!(call.name.as_str(), "goal.finish" | "goal") {
                continue;
            }
            let native = match local_ai_core::tool_interface::expand(call) {
                Ok(Some(call)) => call,
                Ok(None) => call.clone(),
                Err(_) => continue,
            };
            if native.name != "goal.finish" {
                continue;
            }
            let active = self.view.active_goal_plan(bound.binding.task_id)?;
            if active.goal.conversation_id != row.conversation_id {
                return Err(NativeChatHistoryError::Invalid("goal conversation"));
            }
            let goal = GoalControlStore::retained_model_finish(
                &self.core_root.join("workflow/goal-control.db"),
                GoalFinishScope {
                    owner_id: active.goal.owner_id,
                    owner_goal_id: active.goal.goal_id,
                    task_id: active.goal.task_id,
                    conversation_id: row.conversation_id,
                },
                &GoalCallIdentity {
                    model_turn_id: Some(turn),
                    requested_at_ms: Some(bound.request.queued_at_ms),
                    call_id: native.call_id,
                    tool: native.name,
                    arguments_sha256: crate::platform::canonical_json_sha256(&native.arguments)?,
                },
            )?;
            if let Some(result) = goal.and_then(|goal| goal.result) {
                if text != result {
                    if !text.is_empty() {
                        text.push_str("\n\n");
                    }
                    text.push_str(&result);
                }
            }
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{InboxEntryId, OwnerId, ProfileId, ProjectId};
    use local_ai_memory::{ContextScope, ConversationCreate, MemoryStore, NewMessage};
    fn fixture() -> (
        tempfile::TempDir,
        MemoryStore,
        EvidenceStore,
        CoreBinding,
        BranchId,
    ) {
        let temp = tempfile::tempdir().unwrap();
        local_ai_host::private_fs::restrict(temp.path()).unwrap();
        let mut writer = MemoryStore::open(temp.path().join("memory.db"), 1).unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let cid = ConversationId::new();
        let branch = BranchId::new();
        writer
            .create_conversation(&ConversationCreate {
                conversation_id: cid,
                initial_branch_id: branch,
                scope: ContextScope {
                    owner_id: OwnerId::new(),
                    profile_id: Some(ProfileId::new()),
                    project_id: None,
                    conversation_id: Some(cid),
                },
                temporary: false,
                contribution_enabled: false,
                created_at_ms: 1,
            })
            .unwrap();
        (
            temp,
            writer,
            evidence,
            CoreBinding {
                conversation_id: cid,
                source_project_id: None,
                session: None,
            },
            branch,
        )
    }
    fn append(
        writer: &mut MemoryStore,
        cid: ConversationId,
        branch: BranchId,
        role: MessageRole,
        text: &str,
        at: i64,
    ) -> MessageRecord {
        let input = NewMessage {
            message_id: MessageId::new(),
            conversation_id: cid,
            branch_id: branch,
            role,
            content: text.into(),
            occurred_at_ms: at,
            parent_message_id: None,
            retry_of_message_id: None,
            edit_of_message_id: None,
        };
        if role == MessageRole::Owner {
            writer
                .enqueue_owner_message(&input, InboxEntryId::new(), "America/Phoenix", 1)
                .unwrap()
                .0
        } else {
            writer.append_message(&input).unwrap()
        }
    }
    #[test]
    fn transcript_exports_older_public_rows_across_internal_pages_without_truncation() {
        let (temp, mut writer, evidence, binding, branch) = fixture();
        let first = "old owner text — before compaction";
        append(
            &mut writer,
            binding.conversation_id,
            branch,
            MessageRole::Owner,
            first,
            2,
        );
        for at in 3..450 {
            append(
                &mut writer,
                binding.conversation_id,
                branch,
                MessageRole::Controller,
                "private controller material",
                at,
            );
        }
        append(
            &mut writer,
            binding.conversation_id,
            branch,
            MessageRole::Owner,
            "latest owner text",
            450,
        );
        let history =
            NativeChatHistory::open(&temp.path().canonicalize().unwrap(), &binding, &evidence)
                .unwrap();
        let bytes = history.transcript_markdown("History Ω", 4096).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            "# History Ω\n\n## You\n\nold owner text — before compaction\n\n## You\n\nlatest owner text\n\n"
        );
        assert!(matches!(
            history.transcript_markdown("History Ω", 20),
            Err(NativeChatHistoryError::TooLarge)
        ));
        append(
            &mut writer,
            binding.conversation_id,
            branch,
            MessageRole::Assistant,
            "unverified assistant text",
            451,
        );
        assert!(
            history.transcript_markdown("History Ω", 4096).is_err(),
            "corrupt replies must not be silently omitted"
        );
    }
    #[test]
    fn literal_owner_text_and_internal_only_windows_have_progressing_raw_cursors() {
        let (temp, mut writer, evidence, binding, branch) = fixture();
        let owner = append(
            &mut writer,
            binding.conversation_id,
            branch,
            MessageRole::Owner,
            r#"{"kind":"settled_model_response","text":"literal owner JSON"}"#,
            2,
        );
        let tool = append(
            &mut writer,
            binding.conversation_id,
            branch,
            MessageRole::Tool,
            "internal tool record",
            3,
        );
        let controller = append(
            &mut writer,
            binding.conversation_id,
            branch,
            MessageRole::Controller,
            "internal compaction saved",
            4,
        );
        let history =
            NativeChatHistory::open(&temp.path().canonicalize().unwrap(), &binding, &evidence)
                .unwrap();
        assert_eq!(history.initial_branch_id().unwrap(), branch);
        let latest = history
            .page(branch, MessageWindowAnchor::Latest, 2)
            .unwrap();
        assert!(latest.messages.is_empty());
        assert_eq!(latest.skipped_internal_records, 2);
        assert!(latest.has_older);
        assert_eq!(latest.raw_cursor.first_message_id, Some(tool.message_id));
        assert_eq!(
            latest.raw_cursor.last_message_id,
            Some(controller.message_id)
        );
        let earlier = history
            .page(
                branch,
                MessageWindowAnchor::Before(latest.raw_cursor.first_message_id.unwrap()),
                2,
            )
            .unwrap();
        assert_eq!(earlier.messages.len(), 1);
        assert_eq!(earlier.messages[0].text, owner.content);
        assert_eq!(earlier.messages[0].role, "user");
        assert_eq!(earlier.messages[0].created_ms, 2);
        assert_eq!(earlier.messages[0].position, 0);
        assert!(earlier.has_newer);
        assert!(!earlier.has_older);
        let at = history
            .page(branch, MessageWindowAnchor::At(owner.message_id), 2)
            .unwrap();
        assert_eq!(at.messages[0].id, owner.message_id);
        let next = append(
            &mut writer,
            binding.conversation_id,
            branch,
            MessageRole::Owner,
            "new owner while reader stays open",
            5,
        );
        let after = history
            .page(branch, MessageWindowAnchor::After(controller.message_id), 2)
            .unwrap();
        assert_eq!(after.messages[0].id, next.message_id);
        assert_eq!(after.messages[0].position, 3);
        drop(history);
        assert_eq!(
            writer.message(owner.message_id).unwrap().content,
            owner.content
        );
    }
    #[test]
    fn branch_cutoffs_and_foreign_anchors_cannot_leak_other_history() {
        let (temp, mut writer, evidence, binding, parent) = fixture();
        let cid = binding.conversation_id;
        let first = append(
            &mut writer,
            cid,
            parent,
            MessageRole::Owner,
            "shared ancestor",
            2,
        );
        let fork_at = append(
            &mut writer,
            cid,
            parent,
            MessageRole::Owner,
            "fork point",
            3,
        );
        let excluded = append(
            &mut writer,
            cid,
            parent,
            MessageRole::Owner,
            "excluded parent tail",
            4,
        );
        let branch = BranchId::new();
        writer
            .fork_branch(cid, branch, parent, fork_at.message_id, 5)
            .unwrap();
        let child = append(
            &mut writer,
            cid,
            branch,
            MessageRole::Owner,
            "child branch",
            6,
        );
        let history =
            NativeChatHistory::open(&temp.path().canonicalize().unwrap(), &binding, &evidence)
                .unwrap();
        let page = history
            .page(branch, MessageWindowAnchor::Latest, 10)
            .unwrap();
        assert_eq!(
            page.messages.iter().map(|row| row.id).collect::<Vec<_>>(),
            vec![first.message_id, fork_at.message_id, child.message_id]
        );
        assert!(
            history
                .page(branch, MessageWindowAnchor::At(excluded.message_id), 10)
                .is_err()
        );
        assert!(
            history
                .page(BranchId::new(), MessageWindowAnchor::Latest, 10)
                .is_err()
        );
    }
    #[test]
    fn corrupt_or_unbound_assistant_rows_fail_instead_of_becoming_empty_chat() {
        for content in ["not a settled envelope".to_owned(),serde_json::json!({"kind":"settled_model_response",
   "model_turn_id":ModelTurnId::new(),"model_response_sha256":Sha256Digest::hash(b"unexecuted model response"),"text":"must not display"}).to_string()] {
   let (temp,mut writer,evidence,binding,branch)=fixture();
   append(&mut writer,binding.conversation_id,branch,MessageRole::Assistant,&content,2);
   let history=NativeChatHistory::open(&temp.path().canonicalize().unwrap(),&binding,&evidence).unwrap();
   assert!(history.page(branch,MessageWindowAnchor::Latest,10).is_err());
   assert!(history.settled_message_for_request(MessageId::new()).is_err(),"Unbound envelopes cannot settle a provisional reply");
  }
    }
    #[test]
    fn wrong_custody_project_or_conversation_and_missing_core_never_open_a_writer() {
        let (temp, _writer, evidence, mut binding, _) = fixture();
        let root = temp.path().canonicalize().unwrap();
        binding.source_project_id = Some(ProjectId::new());
        assert!(NativeChatHistory::open(&root, &binding, &evidence).is_err());
        binding.source_project_id = None;
        binding.conversation_id = ConversationId::new();
        assert!(NativeChatHistory::open(&root, &binding, &evidence).is_err());
        let missing = root.join("missing-core");
        assert!(NativeChatHistory::open(&missing, &binding, &evidence).is_err());
        assert!(!missing.exists());
        let unrelated = EvidenceStore::open(root.join("unrelated-evidence")).unwrap();
        assert!(NativeChatHistory::open(&root, &binding, &unrelated).is_err());
    }
    #[test]
    fn preferred_branch_uses_bound_tasks_fork_source_instead_of_initial_metadata() {
        use local_ai_core::{
            DispositionId, EventId, GoalId, PlanId, PlanNodeId, TaskId, WorkbenchId,
        };
        use local_ai_memory::{
            Disposition, DispositionKind, DurableGoalDraft, GoalPlanStart, PlanNodeDefinition,
            PlanNodeKind, PlanRevisionDraft,
        };
        let (temp, mut writer, evidence, mut binding, parent) = fixture();
        let cid = binding.conversation_id;
        let ancestor = append(
            &mut writer,
            cid,
            parent,
            MessageRole::Owner,
            "original owner",
            2,
        );
        let branch = BranchId::new();
        writer
            .fork_branch(cid, branch, parent, ancestor.message_id, 3)
            .unwrap();
        let message = NewMessage {
            message_id: MessageId::new(),
            conversation_id: cid,
            branch_id: branch,
            role: MessageRole::Owner,
            content: "explicit owner task on fork".into(),
            occurred_at_ms: 4,
            parent_message_id: Some(ancestor.message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        };
        let (_, inbox, _) = writer
            .enqueue_owner_message(&message, InboxEntryId::new(), "America/Phoenix", 1)
            .unwrap();
        let scope = writer.conversation(cid).unwrap().scope;
        let (task, goal, plan, node, disposition) = (
            TaskId::new(),
            GoalId::new(),
            PlanId::new(),
            PlanNodeId::new(),
            DispositionId::new(),
        );
        let started = writer
            .start_durable_goal(&GoalPlanStart {
                scope: scope.clone(),
                disposition: Disposition {
                    disposition_id: disposition,
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind: DispositionKind::AmendActive,
                    goal_id: Some(goal),
                    plan_id: Some(plan),
                    plan_revision: Some(1),
                    occurred_at_ms: 5,
                    rationale: "synthetic Core branch fixture".into(),
                },
                goal: DurableGoalDraft {
                    goal_id: goal,
                    owner_id: scope.owner_id,
                    profile_id: scope.profile_id,
                    project_id: scope.project_id,
                    conversation_id: cid,
                    task_id: task,
                    source_message_id: message.message_id,
                    immutable_objective: "branch reader".into(),
                    success_criteria: vec!["show actual source branch".into()],
                    constraints: vec![],
                    non_goals: vec![],
                    created_at_ms: 5,
                },
                plan: PlanRevisionDraft {
                    plan_id: plan,
                    goal_id: goal,
                    revision: 1,
                    previous_revision: None,
                    previous_integrity_sha256: None,
                    source_disposition_id: disposition,
                    reason: "branch projection".into(),
                    budgets: std::collections::BTreeMap::from([("reads".into(), 1)]),
                    nodes: vec![PlanNodeDefinition {
                        node_id: node,
                        parent_node_id: None,
                        dependencies: vec![],
                        kind: PlanNodeKind::Task,
                        objective: "read history".into(),
                        editable_scope: vec!["history".into()],
                        expected_artifacts: vec![],
                        verification_keys: vec!["history".into()],
                        capability_requirements: vec![],
                        tool_focus: None,
                        resource_requirements: vec![],
                        attempt_limit: 1,
                        completion_audit_required: true,
                    }],
                    created_at_ms: 6,
                },
                event_id: EventId::new(),
            })
            .unwrap();
        binding.session = Some(
            crate::cumulative_agent_session::CumulativeAgentSessionScope {
                owner_id: scope.owner_id,
                workbench_id: WorkbenchId::new(),
                task_id: task,
                plan_id: plan,
                plan_revision: 1,
                plan_integrity_sha256: started.plan.integrity_sha256,
                node_id: node,
            },
        );
        let history =
            NativeChatHistory::open(&temp.path().canonicalize().unwrap(), &binding, &evidence)
                .unwrap();
        assert_eq!(history.initial_branch_id().unwrap(), parent);
        assert_eq!(history.preferred_branch_id().unwrap(), branch);
        let page = history
            .page(
                history.preferred_branch_id().unwrap(),
                MessageWindowAnchor::Latest,
                10,
            )
            .unwrap();
        assert_eq!(page.messages.last().unwrap().id, message.message_id);
    }
}
