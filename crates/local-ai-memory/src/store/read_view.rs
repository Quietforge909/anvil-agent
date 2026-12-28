//! Native UI reads use the original integrity-checked Core projections without
//! opening a second controller, migrating schema, or loading a whole transcript.
use super::{
    APPLICATION_ID, MemoryStore, MemoryStoreError, SCHEMA_VERSION, message_from_row, u64_to_i64,
    verify_message, visible_branch_cutoffs,
};
use crate::{ConversationRecord, GoalPlanStartReceipt, MessageRecord};
use local_ai_core::{BranchId, ConversationId, MessageId, TaskId};
use local_ai_host::{filesystem::Root, private_fs};
use rusqlite::{Connection, OpenFlags, params};
use serde::Serialize;
use std::{collections::BTreeMap, fs::File, path::Path, time::Duration};

#[derive(Clone, Copy, Debug)]
pub enum MessageWindowAnchor {
    Latest,
    Before(MessageId),
    After(MessageId),
    At(MessageId),
}
#[derive(Clone, Debug, Serialize)]
pub struct VisibleMessageWindow {
    pub messages: Vec<MessageRecord>,
    /// Ordinal within this visible branch history, independent of global seq gaps.
    pub first_position: u64,
    pub total_records: u64,
    pub has_older: bool,
    pub has_newer: bool,
}
pub struct ReadOnlyMemoryView {
    store: MemoryStore,
    _file: File,
    _root: Root,
}
impl ReadOnlyMemoryView {
    /// Existing private database only. SQLite may use its normal WAL read
    /// coordination; no application rows, migrations, checkpoints or pragmas
    /// that alter stored policy are written by this entry point.
    pub fn open(path: &Path, busy_timeout: Duration) -> Result<Self, MemoryStoreError> {
        if busy_timeout.is_zero() {
            return Err(MemoryStoreError::InvalidInput("read view timeout"));
        }
        let root = Root::open(
            path.parent()
                .ok_or_else(|| MemoryStoreError::InvalidPath(path.into()))?,
        )?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| MemoryStoreError::InvalidPath(path.into()))?;
        let (file, before) = root.open_read(name).map_err(std::io::Error::other)?;
        if before.links != 1 || !private_fs::is_owner_private(path)? {
            return Err(MemoryStoreError::UnsafePermissions(path.into()));
        }
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(busy_timeout)?;
        let (_, after) = root.open_read(name).map_err(std::io::Error::other)?;
        if (before.device, before.inode) != (after.device, after.inode) || after.links != 1 {
            return Err(MemoryStoreError::InvalidPath(path.into()));
        }
        let application_id: i64 =
            connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
        if application_id != APPLICATION_ID {
            return Err(MemoryStoreError::WrongApplicationId { application_id });
        }
        let schema: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if schema > SCHEMA_VERSION {
            return Err(MemoryStoreError::NewerSchema { current: schema });
        }
        if schema != SCHEMA_VERSION {
            return Err(MemoryStoreError::InvalidInput(
                "read view requires an already migrated Core",
            ));
        }
        Ok(Self {
            store: MemoryStore { connection },
            _file: file,
            _root: root,
        })
    }
    /// Read the existing integrity-checked immutable action binding. No writer,
    /// migration or action replay is opened by UI evidence reconstruction.
    pub fn action_attempt(&self,id:local_ai_core::ActionAttemptId)->Result<crate::ActionAttempt,MemoryStoreError>{self.store.action_attempt(id)}
    pub fn conversation(&self, id: ConversationId) -> Result<ConversationRecord, MemoryStoreError> {
        self.store.conversation(id)
    }
    pub fn active_goal_plan(&self, id: TaskId) -> Result<GoalPlanStartReceipt, MemoryStoreError> {
        self.store.active_goal_plan(id)
    }
    /// A missing agent-session file is safe only before any Core model/action
    /// preparation. Read the actual immutable checkpoint and reject even an
    /// unexecuted/failed request; projections alone cannot prove this boundary.
    pub fn pre_model_checkpoint(
        &self, id: local_ai_core::CheckpointId,
    ) -> Result<crate::WorkerCheckpoint, MemoryStoreError> {
        let tx = self.store.connection.unchecked_transaction()?;
        for table in ["model_turn_requests", "model_turn_bindings", "model_turn_dispatch_bindings",
            "model_turn_terminal_results", "nested_model_turn_bindings",
            "action_attempts", "compaction_revisions"] {
            let exists: bool = tx.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {table})"), [], |r| r.get(0))?;
            if exists { return Err(MemoryStoreError::InvalidInput("retained model/action history requires session reconciliation")); }
        }
        let replies: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE role IN ('assistant','tool'))", [], |r| r.get(0))?;
        if replies { return Err(MemoryStoreError::InvalidInput("retained replies require session reconciliation")); }
        let checkpoint = crate::worker::load_worker_checkpoint_optional(&tx, id)?.ok_or(MemoryStoreError::NotFound)?;
        let current: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM worker_checkpoint_heads WHERE lease_id=?1 AND checkpoint_id=?2 AND checkpoint_sha256=?3)",
            params![checkpoint.lease_id.to_string(), id.to_string(), checkpoint.integrity_sha256.as_bytes().as_slice()], |r| r.get(0))?;
        if !current || checkpoint.previous_checkpoint_id.is_some() || checkpoint.current_action_attempt_id.is_some()
            || !checkpoint.open_external_handles.is_empty() {
            return Err(MemoryStoreError::InvalidInput("pre-model checkpoint is not an initial settled boundary"));
        }
        Ok(checkpoint)
    }
    pub fn message(&self, id: MessageId) -> Result<MessageRecord, MemoryStoreError> {
        self.store.message(id)
    }
    /// Reuse the existing full binding/head/history verification without granting
    /// a controller connection or performing a migration.
    pub fn bound_model_turn_by_id(
        &self, turn: local_ai_core::ModelTurnId, evidence: &local_ai_store::EvidenceStore,
    ) -> Result<Option<crate::ModelTurnPreparationReceipt>, MemoryStoreError> {
        self.store.bound_model_turn_by_id(turn, evidence)
    }
    pub fn model_permit_head(&self)->Result<Option<crate::ModelPermitHead>,MemoryStoreError> {self.store.model_permit_head()}
    /// Reuse scheduler/dispatch/terminal integrity checks for a coordinator that
    /// has already fenced the old actor. This never settles or replays a turn.
    pub fn settled_model_runtime(
        &self, task: TaskId, evidence: &local_ai_store::EvidenceStore,
    ) -> Result<Option<crate::ModelTurnTerminalResult>, MemoryStoreError> {
        use rusqlite::OptionalExtension;
        let before=self.store.model_permit_head()?;
        let held=before.as_ref().and_then(|p|p.current_turn_id);
        let latest:Option<String>=match held {
            Some(id)=>Some(id.to_string()),
            None=>self.store.connection.query_row(
                "SELECT turn_id FROM model_turn_bindings ORDER BY bound_at_ms DESC,turn_id DESC LIMIT 1",[],|r|r.get(0)
            ).optional()?,
        };
        let result=if let Some(id)=latest {
            let id=serde_json::from_value(serde_json::Value::String(id))?;
            let bound=self.store.bound_model_turn_by_id(id,evidence)?.ok_or(MemoryStoreError::IntegrityMismatch)?;
            if bound.binding.task_id!=task {return Err(MemoryStoreError::IntegrityMismatch);}
            let head=self.store.model_turn_head(id)?;
            if let Some(dispatch)=self.store.bound_model_dispatch(id,evidence)? {
                let terminal=self.store.model_turn_terminal_result(dispatch.execution_id,evidence)?
                    .ok_or(MemoryStoreError::InvalidInput("model terminal evidence is absent"))?;
                // A terminal runtime receipt can precede its Core settlement.
                // The caller must canonically settle a still-held permit before
                // reassignment. Quarantine requires its original recovery path.
                let settled=matches!(head.status, crate::ModelTurnStatus::Completed | crate::ModelTurnStatus::Failed | crate::ModelTurnStatus::Cancelled | crate::ModelTurnStatus::TimedOut | crate::ModelTurnStatus::Quarantined)
                    && head.outcome==Some(terminal.outcome);
                let interrupted=head.status==crate::ModelTurnStatus::Running && held==Some(id)
                    && terminal.runtime_disposition!=crate::ModelRuntimeDisposition::Quarantined;
                if !(settled||interrupted) || (held.is_some() && terminal.runtime_disposition==crate::ModelRuntimeDisposition::Quarantined) {
                    return Err(MemoryStoreError::InvalidInput("model runtime requires reconciliation"));
                }
                Some(terminal)
            } else {
                if held.is_some() {return Err(MemoryStoreError::IntegrityMismatch);}
                match head.status {
                    crate::ModelTurnStatus::Queued=>{},
                    crate::ModelTurnStatus::Cancelled=>{evidence.verify(head.settlement_evidence_sha256.ok_or(MemoryStoreError::IntegrityMismatch)?)?;},
                    _=>return Err(MemoryStoreError::InvalidInput("model dispatch state is unresolved")),
                }
                None
            }
        } else {
            let dispatched:bool=self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM model_turn_dispatch_bindings)",[],|r|r.get(0))?;
            if dispatched {return Err(MemoryStoreError::IntegrityMismatch);}
            None
        };
        if before!=self.store.model_permit_head()? {return Err(MemoryStoreError::StaleRevision);}
        Ok(result)
    }
    pub fn window(
        &self,
        conversation: ConversationId,
        branch: BranchId,
        anchor: MessageWindowAnchor,
        limit: u32,
    ) -> Result<VisibleMessageWindow, MemoryStoreError> {
        if !conversation.is_v7() || !branch.is_v7() || !(1..=500).contains(&limit) {
            return Err(MemoryStoreError::InvalidInput("message window"));
        }
        let transaction = self.store.connection.unchecked_transaction()?;
        let cutoffs = visible_branch_cutoffs(&transaction, conversation, branch, i64::MAX as u64)?;
        let selected = match anchor {
            MessageWindowAnchor::Latest => None,
            MessageWindowAnchor::Before(id)
            | MessageWindowAnchor::After(id)
            | MessageWindowAnchor::At(id) => {
                let row = self.store.message(id)?;
                if row.conversation_id != conversation
                    || !cutoffs
                        .iter()
                        .any(|(branch, cutoff)| row.branch_id == *branch && row.seq <= *cutoff)
                {
                    return Err(MemoryStoreError::NotFound);
                }
                Some(row)
            }
        };
        let limit = limit as usize;
        let messages = match anchor {
            MessageWindowAnchor::Latest => fetch(
                &transaction,
                conversation,
                &cutoffs,
                0,
                i64::MAX as u64,
                true,
                limit,
            )?,
            MessageWindowAnchor::Before(_) => fetch(
                &transaction,
                conversation,
                &cutoffs,
                0,
                selected.as_ref().unwrap().seq.saturating_sub(1),
                true,
                limit,
            )?,
            MessageWindowAnchor::After(_) => fetch(
                &transaction,
                conversation,
                &cutoffs,
                selected.as_ref().unwrap().seq,
                i64::MAX as u64,
                false,
                limit,
            )?,
            MessageWindowAnchor::At(_) => {
                let row = selected.unwrap();
                let mut before = fetch(
                    &transaction,
                    conversation,
                    &cutoffs,
                    0,
                    row.seq.saturating_sub(1),
                    true,
                    4.min(limit - 1),
                )?;
                let after = fetch(
                    &transaction,
                    conversation,
                    &cutoffs,
                    row.seq,
                    i64::MAX as u64,
                    false,
                    limit - before.len() - 1,
                )?;
                before.push(row);
                before.extend(after);
                before
            }
        };
        let total = count(&transaction, conversation, &cutoffs, i64::MAX as u64)?;
        let first_position = if let Some(first) = messages.first() {
            count(
                &transaction,
                conversation,
                &cutoffs,
                first.seq.saturating_sub(1),
            )?
        } else {
            match anchor {
                MessageWindowAnchor::After(_) => total,
                _ => 0,
            }
        };
        let last_position = first_position
            .checked_add(messages.len() as u64)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        transaction.commit()?;
        Ok(VisibleMessageWindow {
            has_older: first_position > 0,
            has_newer: last_position < total,
            messages,
            first_position,
            total_records: total,
        })
    }
}
fn count(
    db: &Connection,
    conversation: ConversationId,
    cutoffs: &[(BranchId, u64)],
    upper: u64,
) -> Result<u64, MemoryStoreError> {
    let mut total = 0_u64;
    for (branch, cutoff) in cutoffs {
        let value: i64 = db.query_row(
            "SELECT COUNT(*) FROM messages WHERE conversation_id=?1 AND branch_id=?2 AND seq<=?3",
            params![
                conversation.to_string(),
                branch.to_string(),
                u64_to_i64(upper.min(*cutoff))?
            ],
            |row| row.get(0),
        )?;
        total = total
            .checked_add(u64::try_from(value).map_err(|_| MemoryStoreError::IntegrityMismatch)?)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
    }
    Ok(total)
}
fn fetch(
    db: &Connection,
    conversation: ConversationId,
    cutoffs: &[(BranchId, u64)],
    lower: u64,
    upper: u64,
    reverse: bool,
    limit: usize,
) -> Result<Vec<MessageRecord>, MemoryStoreError> {
    if limit == 0 {
        return Ok(vec![]);
    }
    let mut frontier = BTreeMap::new();
    let order = if reverse { "DESC" } else { "ASC" };
    let sql = format!(
        "SELECT seq,message_id,conversation_id,branch_id,role,content,occurred_at_ms,parent_message_id,retry_of_message_id,edit_of_message_id,integrity_sha256 FROM messages WHERE conversation_id=?1 AND branch_id=?2 AND seq>?3 AND seq<=?4 ORDER BY seq {order} LIMIT ?5"
    );
    for (branch, cutoff) in cutoffs {
        let mut statement = db.prepare(&sql)?;
        let rows = statement.query_map(
            params![
                conversation.to_string(),
                branch.to_string(),
                u64_to_i64(lower)?,
                u64_to_i64(upper.min(*cutoff))?,
                limit as i64
            ],
            message_from_row,
        )?;
        for row in rows {
            let row = row?;
            verify_message(&row)?;
            if frontier.insert(row.seq, row).is_some() {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            if frontier.len() > limit {
                if reverse {
                    frontier.pop_first();
                } else {
                    frontier.pop_last();
                }
            }
        }
    }
    Ok(frontier.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContextScope, ConversationCreate, MessageRole, NewMessage};
    use local_ai_core::{InboxEntryId, OwnerId, ProfileId};
    fn fixture() -> (tempfile::TempDir, MemoryStore, ConversationId, BranchId) {
        let temp = tempfile::tempdir().unwrap();
        private_fs::restrict(temp.path()).unwrap();
        let mut store = MemoryStore::open(temp.path().join("memory.db"), 1).unwrap();
        let (conversation, branch) = (ConversationId::new(), BranchId::new());
        store
            .create_conversation(&ConversationCreate {
                conversation_id: conversation,
                initial_branch_id: branch,
                scope: ContextScope {
                    owner_id: OwnerId::new(),
                    profile_id: Some(ProfileId::new()),
                    project_id: None,
                    conversation_id: Some(conversation),
                },
                temporary: false,
                contribution_enabled: false,
                created_at_ms: 1,
            })
            .unwrap();
        (temp, store, conversation, branch)
    }
    fn append(
        store: &mut MemoryStore,
        conversation: ConversationId,
        branch: BranchId,
        text: &str,
        at: i64,
    ) -> MessageRecord {
        store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: MessageId::new(),
                    conversation_id: conversation,
                    branch_id: branch,
                    role: MessageRole::Owner,
                    content: text.into(),
                    occurred_at_ms: at,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                1,
            )
            .unwrap()
            .0
    }
    #[test]
    fn live_writer_pages_anchor_exactly_and_reopening_does_not_write_core_data() {
        let (temp, mut writer, conversation, branch) = fixture();
        let mut rows = vec![];
        for n in 0..75 {
            rows.push(append(
                &mut writer,
                conversation,
                branch,
                &format!("owner {n}"),
                n + 2,
            ));
        }
        let view = ReadOnlyMemoryView::open(&temp.path().join("memory.db"), Duration::from_secs(1))
            .unwrap();
        let latest = view
            .window(conversation, branch, MessageWindowAnchor::Latest, 30)
            .unwrap();
        assert_eq!(latest.messages.len(), 30);
        assert_eq!(latest.first_position, 45);
        assert_eq!(latest.total_records, 75);
        let older = view
            .window(
                conversation,
                branch,
                MessageWindowAnchor::Before(latest.messages[0].message_id),
                30,
            )
            .unwrap();
        assert_eq!(older.first_position, 15);
        assert_eq!(
            older.messages.last().unwrap().message_id,
            rows[44].message_id
        );
        let at = view
            .window(
                conversation,
                branch,
                MessageWindowAnchor::At(rows[30].message_id),
                10,
            )
            .unwrap();
        assert_eq!(at.messages[4].message_id, rows[30].message_id);
        assert_eq!(at.first_position, 26);
        let newer = append(&mut writer, conversation, branch, "new owner message", 100);
        let page = view
            .window(
                conversation,
                branch,
                MessageWindowAnchor::After(rows[74].message_id),
                30,
            )
            .unwrap();
        assert_eq!(page.messages[0].message_id, newer.message_id);
        assert_eq!(page.total_records, 76);
        assert!(
            view.store
                .connection
                .execute("UPDATE messages SET content='forbidden'", [])
                .is_err()
        );
        drop(view);
        assert_eq!(
            writer.message(newer.message_id).unwrap().content,
            "new owner message"
        );
    }
    #[test]
    fn fork_cutoffs_and_foreign_anchors_are_preserved_in_reverse_windows() {
        let (temp, mut writer, conversation, branch) = fixture();
        let a = append(&mut writer, conversation, branch, "a", 2);
        let b = append(&mut writer, conversation, branch, "b", 3);
        let excluded = append(&mut writer, conversation, branch, "excluded parent tail", 4);
        let fork = BranchId::new();
        writer
            .fork_branch(conversation, fork, branch, b.message_id, 5)
            .unwrap();
        let c = append(&mut writer, conversation, fork, "fork c", 6);
        let view = ReadOnlyMemoryView::open(&temp.path().join("memory.db"), Duration::from_secs(1))
            .unwrap();
        let page = view
            .window(conversation, fork, MessageWindowAnchor::Latest, 30)
            .unwrap();
        assert_eq!(
            page.messages
                .iter()
                .map(|row| row.message_id)
                .collect::<Vec<_>>(),
            vec![a.message_id, b.message_id, c.message_id]
        );
        assert_eq!(page.first_position, 0);
        assert_eq!(page.total_records, 3);
        assert!(
            view.window(
                conversation,
                fork,
                MessageWindowAnchor::At(excluded.message_id),
                30
            )
            .is_err()
        );
        assert!(
            view.window(ConversationId::new(), fork, MessageWindowAnchor::Latest, 30)
                .is_err()
        );
    }
    #[test]
    fn missing_and_unmigrated_or_corrupt_sources_never_become_an_empty_success() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing.db");
        assert!(ReadOnlyMemoryView::open(&missing, Duration::from_secs(1)).is_err());
        assert!(!missing.exists());
        let path = temp.path().join("wrong.db");
        let file = private_fs::create_file(&path, false).unwrap();
        drop(file);
        assert!(ReadOnlyMemoryView::open(&path, Duration::from_secs(1)).is_err());
        let (temp, mut writer, conversation, branch) = fixture();
        let row = append(&mut writer, conversation, branch, "original", 2);
        writer
            .connection
            .execute_batch("DROP TRIGGER messages_no_update;UPDATE messages SET content='tampered'")
            .unwrap();
        let view = ReadOnlyMemoryView::open(&temp.path().join("memory.db"), Duration::from_secs(1))
            .unwrap();
        assert!(
            view.window(
                conversation,
                branch,
                MessageWindowAnchor::At(row.message_id),
                30
            )
            .is_err()
        );
    }
}
