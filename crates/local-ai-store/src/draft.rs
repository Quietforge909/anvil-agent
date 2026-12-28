use local_ai_core::{ActionId, DraftId, Sha256Digest, TaskId};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use uuid::Uuid;

const APPLICATION_ID: i64 = 0x4c_41_49_44;
const SCHEMA_VERSION: i64 = 1;

const MIGRATION_1: &str = r"
CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE drafts (
    draft_id BLOB PRIMARY KEY CHECK(length(draft_id) = 16),
    task_id BLOB NOT NULL CHECK(length(task_id) = 16),
    path TEXT NOT NULL CHECK(length(path) BETWEEN 1 AND 4096),
    base_workspace_revision BLOB NOT NULL CHECK(length(base_workspace_revision) = 32),
    preimage_sha256 BLOB CHECK(preimage_sha256 IS NULL OR length(preimage_sha256) = 32),
    content_sha256 BLOB NOT NULL CHECK(length(content_sha256) = 32),
    accepted_bytes INTEGER NOT NULL CHECK(accepted_bytes >= 0),
    append_count INTEGER NOT NULL CHECK(append_count >= 0),
    version INTEGER NOT NULL CHECK(version >= 1),
    status TEXT NOT NULL CHECK(status IN ('open', 'committed', 'abandoned')),
    created_by_action_id BLOB NOT NULL CHECK(length(created_by_action_id) = 16),
    updated_by_action_id BLOB NOT NULL CHECK(length(updated_by_action_id) = 16),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= created_at_ms)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX one_open_draft_per_task_path
ON drafts(task_id, path) WHERE status = 'open';

CREATE INDEX open_drafts_by_task
ON drafts(task_id, updated_at_ms, draft_id) WHERE status = 'open';

CREATE TABLE draft_chunks (
    draft_id BLOB NOT NULL REFERENCES drafts(draft_id),
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    start_offset INTEGER NOT NULL CHECK(start_offset >= 0),
    byte_count INTEGER NOT NULL CHECK(byte_count > 0),
    evidence_sha256 BLOB NOT NULL CHECK(length(evidence_sha256) = 32),
    accepted_by_action_id BLOB NOT NULL UNIQUE CHECK(length(accepted_by_action_id) = 16),
    request_sha256 BLOB NOT NULL CHECK(length(request_sha256) = 32),
    PRIMARY KEY(draft_id, ordinal),
    UNIQUE(draft_id, start_offset)
) STRICT, WITHOUT ROWID;

CREATE TABLE draft_events (
    event_seq INTEGER PRIMARY KEY,
    draft_id BLOB NOT NULL REFERENCES drafts(draft_id),
    action_id BLOB NOT NULL UNIQUE CHECK(length(action_id) = 16),
    request_sha256 BLOB NOT NULL CHECK(length(request_sha256) = 32),
    event_kind TEXT NOT NULL CHECK(event_kind IN (
        'begun', 'appended', 'rebased', 'committed', 'abandoned'
    )),
    before_version INTEGER CHECK(before_version IS NULL OR before_version >= 1),
    after_version INTEGER NOT NULL CHECK(after_version >= 1),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    occurred_at_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX draft_events_by_draft
ON draft_events(draft_id, event_seq);

CREATE TRIGGER draft_events_reject_update
BEFORE UPDATE ON draft_events
BEGIN
    SELECT RAISE(ABORT, 'draft events are append-only');
END;

CREATE TRIGGER draft_events_reject_delete
BEFORE DELETE ON draft_events
BEGIN
    SELECT RAISE(ABORT, 'draft events are append-only');
END;

CREATE TRIGGER draft_chunks_reject_update
BEFORE UPDATE ON draft_chunks
BEGIN
    SELECT RAISE(ABORT, 'draft chunks are immutable');
END;

CREATE TRIGGER draft_chunks_reject_delete
BEFORE DELETE ON draft_chunks
BEGIN
    SELECT RAISE(ABORT, 'draft chunks are immutable');
END;
";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    Open,
    Committed,
    Abandoned,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftEventKind {
    Begun,
    Appended,
    Rebased,
    Committed,
    Abandoned,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftRecord {
    pub draft_id: DraftId,
    pub task_id: TaskId,
    pub path: String,
    pub base_workspace_revision: Sha256Digest,
    pub preimage_sha256: Option<Sha256Digest>,
    pub content_sha256: Sha256Digest,
    pub accepted_bytes: u64,
    pub append_count: u32,
    pub version: u64,
    pub status: DraftStatus,
    pub created_by_action_id: ActionId,
    pub updated_by_action_id: ActionId,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl DraftRecord {
    fn validate(&self) -> Result<(), DraftStoreError> {
        if !self.draft_id.is_v7()
            || !self.task_id.is_v7()
            || !self.created_by_action_id.is_v7()
            || !self.updated_by_action_id.is_v7()
            || self.path.is_empty()
            || self.path.len() > 4_096
            || self.version == 0
            || self.updated_at_ms < self.created_at_ms
            || ((self.accepted_bytes == 0) != (self.append_count == 0))
            || (self.accepted_bytes == 0 && self.content_sha256 != Sha256Digest::hash(b""))
        {
            return Err(DraftStoreError::InvalidStoredValue("draft record"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftChunk {
    pub draft_id: DraftId,
    pub ordinal: u32,
    pub start_offset: u64,
    pub byte_count: u64,
    pub evidence_sha256: Sha256Digest,
    pub accepted_by_action_id: ActionId,
    pub request_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DraftEventReplay {
    pub kind: DraftEventKind,
    pub request_sha256: Sha256Digest,
    pub record: DraftRecord,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DraftStoreOutcome {
    Applied(DraftRecord),
    Replayed(DraftRecord),
}

impl DraftStoreOutcome {
    #[must_use]
    pub const fn record(&self) -> &DraftRecord {
        match self {
            Self::Applied(record) | Self::Replayed(record) => record,
        }
    }

    #[must_use]
    pub const fn replayed(&self) -> bool {
        matches!(self, Self::Replayed(_))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DraftStoreOptions {
    pub busy_timeout: Duration,
    pub max_open_drafts_per_task: u32,
}

impl Default for DraftStoreOptions {
    fn default() -> Self {
        Self {
            busy_timeout: Duration::from_secs(5),
            max_open_drafts_per_task: 32,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BeginDraft {
    pub task_id: TaskId,
    pub path: String,
    pub base_workspace_revision: Sha256Digest,
    pub preimage_sha256: Option<Sha256Digest>,
    pub action_id: ActionId,
    pub request_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppendDraft {
    pub draft_id: DraftId,
    pub expected_version: u64,
    pub expected_offset: u64,
    pub expected_workspace_revision: Sha256Digest,
    pub evidence_sha256: Sha256Digest,
    pub chunk_bytes: u64,
    pub content_sha256: Sha256Digest,
    pub action_id: ActionId,
    pub request_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RebaseDraft {
    pub draft_id: DraftId,
    pub expected_version: u64,
    pub expected_workspace_revision: Sha256Digest,
    pub new_workspace_revision: Sha256Digest,
    pub action_id: ActionId,
    pub request_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinishDraft {
    pub draft_id: DraftId,
    pub expected_version: u64,
    pub expected_workspace_revision: Sha256Digest,
    pub status: DraftStatus,
    pub action_id: ActionId,
    pub request_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

pub struct DraftStore {
    connection: Connection,
    max_open_drafts_per_task: u32,
}

impl DraftStore {
    pub fn open(path: impl AsRef<Path>, migration_time_ms: i64) -> Result<Self, DraftStoreError> {
        Self::open_with_options(path, migration_time_ms, DraftStoreOptions::default())
    }

    pub fn open_with_options(
        path: impl AsRef<Path>,
        migration_time_ms: i64,
        options: DraftStoreOptions,
    ) -> Result<Self, DraftStoreError> {
        if options.busy_timeout.is_zero() || options.max_open_drafts_per_task == 0 {
            return Err(DraftStoreError::InvalidOptions);
        }
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.is_dir()
        {
            return Err(DraftStoreError::InvalidParent(parent.to_owned()));
        }
        let mut connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(options.busy_timeout)?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        let application_id: i64 =
            connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
        if application_id == 0 {
            connection.pragma_update(None, "application_id", APPLICATION_ID)?;
        } else if application_id != APPLICATION_ID {
            return Err(DraftStoreError::WrongApplicationId { application_id });
        }
        apply_migrations(&mut connection, migration_time_ms)?;
        Ok(Self {
            connection,
            max_open_drafts_per_task: options.max_open_drafts_per_task,
        })
    }

    pub fn begin(&mut self, request: &BeginDraft) -> Result<DraftStoreOutcome, DraftStoreError> {
        validate_begin(request)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(record) =
            replay_action(&transaction, request.action_id, request.request_sha256)?
        {
            transaction.commit()?;
            return Ok(DraftStoreOutcome::Replayed(record));
        }
        let open_count: i64 = transaction.query_row(
            "SELECT count(*) FROM drafts WHERE task_id = ?1 AND status = 'open'",
            [request.task_id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        if open_count >= i64::from(self.max_open_drafts_per_task) {
            return Err(DraftStoreError::OpenDraftLimit {
                maximum: self.max_open_drafts_per_task,
            });
        }
        let path_conflict: bool = transaction.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM drafts
                WHERE task_id = ?1 AND path = ?2 AND status = 'open'
             )",
            params![request.task_id.as_bytes().as_slice(), request.path],
            |row| row.get(0),
        )?;
        if path_conflict {
            return Err(DraftStoreError::OpenPathConflict(request.path.clone()));
        }
        let record = DraftRecord {
            draft_id: DraftId::new(),
            task_id: request.task_id,
            path: request.path.clone(),
            base_workspace_revision: request.base_workspace_revision,
            preimage_sha256: request.preimage_sha256,
            content_sha256: Sha256Digest::hash(b""),
            accepted_bytes: 0,
            append_count: 0,
            version: 1,
            status: DraftStatus::Open,
            created_by_action_id: request.action_id,
            updated_by_action_id: request.action_id,
            created_at_ms: request.occurred_at_ms,
            updated_at_ms: request.occurred_at_ms,
        };
        insert_draft(&transaction, &record)?;
        insert_event(
            &transaction,
            DraftEventKind::Begun,
            None,
            &record,
            request.action_id,
            request.request_sha256,
            request.occurred_at_ms,
        )?;
        transaction.commit()?;
        Ok(DraftStoreOutcome::Applied(record))
    }

    pub fn append(&mut self, request: &AppendDraft) -> Result<DraftStoreOutcome, DraftStoreError> {
        validate_append(request)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(record) =
            replay_action(&transaction, request.action_id, request.request_sha256)?
        {
            transaction.commit()?;
            return Ok(DraftStoreOutcome::Replayed(record));
        }
        let mut record = load_draft(&transaction, request.draft_id)?
            .ok_or(DraftStoreError::UnknownDraft(request.draft_id))?;
        require_open_version(
            &record,
            request.expected_version,
            request.expected_workspace_revision,
        )?;
        if request.expected_offset != record.accepted_bytes {
            return Err(DraftStoreError::StaleOffset {
                expected: record.accepted_bytes,
                actual: request.expected_offset,
            });
        }
        let new_bytes = record
            .accepted_bytes
            .checked_add(request.chunk_bytes)
            .ok_or(DraftStoreError::CountOverflow)?;
        let ordinal = record.append_count;
        transaction.execute(
            "INSERT INTO draft_chunks(
                draft_id, ordinal, start_offset, byte_count, evidence_sha256,
                accepted_by_action_id, request_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                record.draft_id.as_bytes().as_slice(),
                i64::from(ordinal),
                u64_to_i64(record.accepted_bytes)?,
                u64_to_i64(request.chunk_bytes)?,
                request.evidence_sha256.as_bytes().as_slice(),
                request.action_id.as_bytes().as_slice(),
                request.request_sha256.as_bytes().as_slice(),
            ],
        )?;
        let before_version = record.version;
        record.content_sha256 = request.content_sha256;
        record.accepted_bytes = new_bytes;
        record.append_count = record
            .append_count
            .checked_add(1)
            .ok_or(DraftStoreError::CountOverflow)?;
        record.version = record
            .version
            .checked_add(1)
            .ok_or(DraftStoreError::CountOverflow)?;
        record.updated_by_action_id = request.action_id;
        record.updated_at_ms = request.occurred_at_ms;
        update_draft(&transaction, &record, before_version)?;
        insert_event(
            &transaction,
            DraftEventKind::Appended,
            Some(before_version),
            &record,
            request.action_id,
            request.request_sha256,
            request.occurred_at_ms,
        )?;
        transaction.commit()?;
        Ok(DraftStoreOutcome::Applied(record))
    }

    pub fn rebase(&mut self, request: &RebaseDraft) -> Result<DraftStoreOutcome, DraftStoreError> {
        if request.expected_version == 0
            || !request.draft_id.is_v7()
            || !request.action_id.is_v7()
            || request.occurred_at_ms < 0
            || request.expected_workspace_revision == request.new_workspace_revision
        {
            return Err(DraftStoreError::InvalidRequest);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(record) =
            replay_action(&transaction, request.action_id, request.request_sha256)?
        {
            transaction.commit()?;
            return Ok(DraftStoreOutcome::Replayed(record));
        }
        let mut record = load_draft(&transaction, request.draft_id)?
            .ok_or(DraftStoreError::UnknownDraft(request.draft_id))?;
        require_open_version(
            &record,
            request.expected_version,
            request.expected_workspace_revision,
        )?;
        let before_version = record.version;
        record.base_workspace_revision = request.new_workspace_revision;
        record.version = record
            .version
            .checked_add(1)
            .ok_or(DraftStoreError::CountOverflow)?;
        record.updated_by_action_id = request.action_id;
        record.updated_at_ms = request.occurred_at_ms;
        update_draft(&transaction, &record, before_version)?;
        insert_event(
            &transaction,
            DraftEventKind::Rebased,
            Some(before_version),
            &record,
            request.action_id,
            request.request_sha256,
            request.occurred_at_ms,
        )?;
        transaction.commit()?;
        Ok(DraftStoreOutcome::Applied(record))
    }

    pub fn finish(&mut self, request: &FinishDraft) -> Result<DraftStoreOutcome, DraftStoreError> {
        self.finish_mode(request, false)
    }

    /// Settle a unified writer publication, including an explicitly requested
    /// empty file. Legacy draft commits retain their non-empty contract.
    pub fn finish_file_write(
        &mut self,
        request: &FinishDraft,
    ) -> Result<DraftStoreOutcome, DraftStoreError> {
        self.finish_mode(request, true)
    }

    fn finish_mode(
        &mut self,
        request: &FinishDraft,
        allow_empty: bool,
    ) -> Result<DraftStoreOutcome, DraftStoreError> {
        if request.expected_version == 0
            || !request.draft_id.is_v7()
            || !request.action_id.is_v7()
            || request.occurred_at_ms < 0
            || request.status == DraftStatus::Open
        {
            return Err(DraftStoreError::InvalidRequest);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(record) =
            replay_action(&transaction, request.action_id, request.request_sha256)?
        {
            transaction.commit()?;
            return Ok(DraftStoreOutcome::Replayed(record));
        }
        let mut record = load_draft(&transaction, request.draft_id)?
            .ok_or(DraftStoreError::UnknownDraft(request.draft_id))?;
        require_open_version(
            &record,
            request.expected_version,
            request.expected_workspace_revision,
        )?;
        if request.status == DraftStatus::Committed && record.accepted_bytes == 0 && !allow_empty {
            return Err(DraftStoreError::EmptyCommit);
        }
        let before_version = record.version;
        record.status = request.status;
        record.version = record
            .version
            .checked_add(1)
            .ok_or(DraftStoreError::CountOverflow)?;
        record.updated_by_action_id = request.action_id;
        record.updated_at_ms = request.occurred_at_ms;
        update_draft(&transaction, &record, before_version)?;
        let kind = match request.status {
            DraftStatus::Committed => DraftEventKind::Committed,
            DraftStatus::Abandoned => DraftEventKind::Abandoned,
            DraftStatus::Open => return Err(DraftStoreError::InvalidRequest),
        };
        insert_event(
            &transaction,
            kind,
            Some(before_version),
            &record,
            request.action_id,
            request.request_sha256,
            request.occurred_at_ms,
        )?;
        transaction.commit()?;
        Ok(DraftStoreOutcome::Applied(record))
    }

    pub fn get(&self, draft_id: DraftId) -> Result<Option<DraftRecord>, DraftStoreError> {
        load_draft(&self.connection, draft_id)
    }

    pub fn open_for_task(&self, task_id: TaskId) -> Result<Vec<DraftRecord>, DraftStoreError> {
        self.for_task(task_id, true)
    }

    /// Retained task identities, including closed drafts readable by file.read.
    pub fn for_task(&self, task_id: TaskId, only_open: bool) -> Result<Vec<DraftRecord>, DraftStoreError> {
        if !task_id.is_v7() {
            return Err(DraftStoreError::InvalidRequest);
        }
        let mut statement = self.connection.prepare(
            "SELECT draft_id, task_id, path, base_workspace_revision,
                    preimage_sha256, content_sha256, accepted_bytes,
                    append_count, version, status, created_by_action_id,
                    updated_by_action_id, created_at_ms, updated_at_ms
             FROM drafts
             WHERE task_id = ?1 AND (?2 = 0 OR status = 'open')
             ORDER BY updated_at_ms, draft_id",
        )?;
        let rows = statement.query_map(params![task_id.as_bytes().as_slice(),only_open], decode_draft_row)?;
        rows.map(|row| row.map_err(DraftStoreError::from)).collect()
    }

    pub fn chunks(&self, draft_id: DraftId) -> Result<Vec<DraftChunk>, DraftStoreError> {
        if !draft_id.is_v7() {
            return Err(DraftStoreError::InvalidRequest);
        }
        let mut statement = self.connection.prepare(
            "SELECT draft_id, ordinal, start_offset, byte_count,
                    evidence_sha256, accepted_by_action_id, request_sha256
             FROM draft_chunks WHERE draft_id = ?1 ORDER BY ordinal",
        )?;
        let rows = statement.query_map([draft_id.as_bytes().as_slice()], |row| {
            let ordinal: i64 = row.get(1)?;
            Ok(DraftChunk {
                draft_id: DraftId::from_uuid(sql_uuid(row.get(0)?, 0, "draft_id")?),
                ordinal: i64_to_u32(ordinal, 1, "ordinal")?,
                start_offset: i64_to_u64(row.get(2)?, 2, "start_offset")?,
                byte_count: i64_to_u64(row.get(3)?, 3, "byte_count")?,
                evidence_sha256: sql_digest(row.get(4)?, 4, "evidence_sha256")?,
                accepted_by_action_id: ActionId::from_uuid(sql_uuid(
                    row.get(5)?,
                    5,
                    "accepted_by_action_id",
                )?),
                request_sha256: sql_digest(row.get(6)?, 6, "request_sha256")?,
            })
        })?;
        rows.map(|row| row.map_err(DraftStoreError::from)).collect()
    }

    pub fn event_by_action(
        &self,
        action_id: ActionId,
    ) -> Result<Option<DraftEventReplay>, DraftStoreError> {
        if !action_id.is_v7() {
            return Err(DraftStoreError::InvalidRequest);
        }
        event_for_action(&self.connection, action_id)
    }

    pub fn integrity_check(&self) -> Result<String, DraftStoreError> {
        let result: String = self
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if result != "ok" {
            return Err(DraftStoreError::SqliteIntegrity(result));
        }
        let violations: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
            [],
            |row| row.get(0),
        )?;
        if violations {
            return Err(DraftStoreError::ForeignKeyViolation);
        }
        audit_event_chains(&self.connection)?;
        audit_chunks(&self.connection)?;
        Ok(result)
    }

    #[cfg(test)]
    fn execute_for_test(&self, sql: &str) -> Result<(), rusqlite::Error> {
        self.connection.execute_batch(sql)
    }
}

fn apply_migrations(
    connection: &mut Connection,
    migration_time_ms: i64,
) -> Result<(), DraftStoreError> {
    if migration_time_ms < 0 {
        return Err(DraftStoreError::InvalidRequest);
    }
    let current: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if current > SCHEMA_VERSION {
        return Err(DraftStoreError::NewerSchema { current });
    }
    if current == 0 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_1)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (1, 'transactional-staged-drafts', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        transaction.commit()?;
    }
    Ok(())
}

fn validate_begin(request: &BeginDraft) -> Result<(), DraftStoreError> {
    if !request.task_id.is_v7()
        || !request.action_id.is_v7()
        || request.path.is_empty()
        || request.path.len() > 4_096
        || request.occurred_at_ms < 0
    {
        return Err(DraftStoreError::InvalidRequest);
    }
    Ok(())
}

fn validate_append(request: &AppendDraft) -> Result<(), DraftStoreError> {
    if !request.draft_id.is_v7()
        || !request.action_id.is_v7()
        || request.expected_version == 0
        || request.chunk_bytes == 0
        || request.occurred_at_ms < 0
    {
        return Err(DraftStoreError::InvalidRequest);
    }
    Ok(())
}

fn require_open_version(
    record: &DraftRecord,
    expected_version: u64,
    expected_workspace_revision: Sha256Digest,
) -> Result<(), DraftStoreError> {
    if record.status != DraftStatus::Open {
        return Err(DraftStoreError::InvalidTransition);
    }
    if record.version != expected_version {
        return Err(DraftStoreError::StaleVersion {
            expected: record.version,
            actual: expected_version,
        });
    }
    if record.base_workspace_revision != expected_workspace_revision {
        return Err(DraftStoreError::StaleWorkspaceRevision {
            expected: record.base_workspace_revision,
            actual: expected_workspace_revision,
        });
    }
    Ok(())
}

fn insert_draft(
    transaction: &Transaction<'_>,
    record: &DraftRecord,
) -> Result<(), DraftStoreError> {
    record.validate()?;
    transaction.execute(
        "INSERT INTO drafts(
            draft_id, task_id, path, base_workspace_revision, preimage_sha256,
            content_sha256, accepted_bytes, append_count, version, status,
            created_by_action_id, updated_by_action_id, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            record.draft_id.as_bytes().as_slice(),
            record.task_id.as_bytes().as_slice(),
            record.path,
            record.base_workspace_revision.as_bytes().as_slice(),
            record
                .preimage_sha256
                .map(|value| value.as_bytes().to_vec()),
            record.content_sha256.as_bytes().as_slice(),
            u64_to_i64(record.accepted_bytes)?,
            i64::from(record.append_count),
            u64_to_i64(record.version)?,
            encode_status(record.status),
            record.created_by_action_id.as_bytes().as_slice(),
            record.updated_by_action_id.as_bytes().as_slice(),
            record.created_at_ms,
            record.updated_at_ms,
        ],
    )?;
    Ok(())
}

fn update_draft(
    transaction: &Transaction<'_>,
    record: &DraftRecord,
    before_version: u64,
) -> Result<(), DraftStoreError> {
    record.validate()?;
    let changed = transaction.execute(
        "UPDATE drafts SET
            task_id = ?2, path = ?3, base_workspace_revision = ?4,
            preimage_sha256 = ?5, content_sha256 = ?6, accepted_bytes = ?7,
            append_count = ?8, version = ?9, status = ?10,
            created_by_action_id = ?11, updated_by_action_id = ?12,
            created_at_ms = ?13, updated_at_ms = ?14
         WHERE draft_id = ?1 AND version = ?15 AND status = 'open'",
        params![
            record.draft_id.as_bytes().as_slice(),
            record.task_id.as_bytes().as_slice(),
            record.path,
            record.base_workspace_revision.as_bytes().as_slice(),
            record
                .preimage_sha256
                .map(|value| value.as_bytes().to_vec()),
            record.content_sha256.as_bytes().as_slice(),
            u64_to_i64(record.accepted_bytes)?,
            i64::from(record.append_count),
            u64_to_i64(record.version)?,
            encode_status(record.status),
            record.created_by_action_id.as_bytes().as_slice(),
            record.updated_by_action_id.as_bytes().as_slice(),
            record.created_at_ms,
            record.updated_at_ms,
            u64_to_i64(before_version)?,
        ],
    )?;
    if changed != 1 {
        return Err(DraftStoreError::ConcurrentUpdate);
    }
    Ok(())
}

fn insert_event(
    transaction: &Transaction<'_>,
    kind: DraftEventKind,
    before_version: Option<u64>,
    record: &DraftRecord,
    action_id: ActionId,
    request_sha256: Sha256Digest,
    occurred_at_ms: i64,
) -> Result<(), DraftStoreError> {
    let record_json = serde_json::to_string(record)?;
    transaction.execute(
        "INSERT INTO draft_events(
            draft_id, action_id, request_sha256, event_kind, before_version,
            after_version, record_json, occurred_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            record.draft_id.as_bytes().as_slice(),
            action_id.as_bytes().as_slice(),
            request_sha256.as_bytes().as_slice(),
            encode_event_kind(kind),
            before_version.map(u64_to_i64).transpose()?,
            u64_to_i64(record.version)?,
            record_json,
            occurred_at_ms,
        ],
    )?;
    Ok(())
}

fn replay_action(
    transaction: &Transaction<'_>,
    action_id: ActionId,
    request_sha256: Sha256Digest,
) -> Result<Option<DraftRecord>, DraftStoreError> {
    let Some(event) = event_for_action(transaction, action_id)? else {
        return Ok(None);
    };
    if event.request_sha256 != request_sha256 {
        return Err(DraftStoreError::ActionConflict(action_id));
    }
    Ok(Some(event.record))
}

fn event_for_action(
    connection: &Connection,
    action_id: ActionId,
) -> Result<Option<DraftEventReplay>, DraftStoreError> {
    let raw: Option<(String, Vec<u8>, String)> = connection
        .query_row(
            "SELECT event_kind, request_sha256, record_json
             FROM draft_events WHERE action_id = ?1",
            [action_id.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((kind, request_sha256, record_json)) = raw else {
        return Ok(None);
    };
    let record: DraftRecord = serde_json::from_str(&record_json)?;
    record.validate()?;
    Ok(Some(DraftEventReplay {
        kind: decode_event_kind(&kind)?,
        request_sha256: decode_digest("request_sha256", &request_sha256)?,
        record,
    }))
}

fn load_draft(
    connection: &Connection,
    draft_id: DraftId,
) -> Result<Option<DraftRecord>, DraftStoreError> {
    if !draft_id.is_v7() {
        return Err(DraftStoreError::InvalidRequest);
    }
    connection
        .query_row(
            "SELECT draft_id, task_id, path, base_workspace_revision,
                    preimage_sha256, content_sha256, accepted_bytes,
                    append_count, version, status, created_by_action_id,
                    updated_by_action_id, created_at_ms, updated_at_ms
             FROM drafts WHERE draft_id = ?1",
            [draft_id.as_bytes().as_slice()],
            decode_draft_row,
        )
        .optional()
        .map_err(Into::into)
}

fn decode_draft_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DraftRecord> {
    let record = DraftRecord {
        draft_id: DraftId::from_uuid(sql_uuid(row.get(0)?, 0, "draft_id")?),
        task_id: TaskId::from_uuid(sql_uuid(row.get(1)?, 1, "task_id")?),
        path: row.get(2)?,
        base_workspace_revision: sql_digest(row.get(3)?, 3, "base_workspace_revision")?,
        preimage_sha256: row
            .get::<_, Option<Vec<u8>>>(4)?
            .map(|value| sql_digest(value, 4, "preimage_sha256"))
            .transpose()?,
        content_sha256: sql_digest(row.get(5)?, 5, "content_sha256")?,
        accepted_bytes: i64_to_u64(row.get(6)?, 6, "accepted_bytes")?,
        append_count: i64_to_u32(row.get(7)?, 7, "append_count")?,
        version: i64_to_u64(row.get(8)?, 8, "version")?,
        status: decode_status(&row.get::<_, String>(9)?)?,
        created_by_action_id: ActionId::from_uuid(sql_uuid(
            row.get(10)?,
            10,
            "created_by_action_id",
        )?),
        updated_by_action_id: ActionId::from_uuid(sql_uuid(
            row.get(11)?,
            11,
            "updated_by_action_id",
        )?),
        created_at_ms: row.get(12)?,
        updated_at_ms: row.get(13)?,
    };
    record.validate().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(error))
    })?;
    Ok(record)
}

const fn encode_status(status: DraftStatus) -> &'static str {
    match status {
        DraftStatus::Open => "open",
        DraftStatus::Committed => "committed",
        DraftStatus::Abandoned => "abandoned",
    }
}

fn decode_status(value: &str) -> rusqlite::Result<DraftStatus> {
    match value {
        "open" => Ok(DraftStatus::Open),
        "committed" => Ok(DraftStatus::Committed),
        "abandoned" => Ok(DraftStatus::Abandoned),
        _ => Err(sql_conversion(9, "status")),
    }
}

const fn encode_event_kind(kind: DraftEventKind) -> &'static str {
    match kind {
        DraftEventKind::Begun => "begun",
        DraftEventKind::Appended => "appended",
        DraftEventKind::Rebased => "rebased",
        DraftEventKind::Committed => "committed",
        DraftEventKind::Abandoned => "abandoned",
    }
}

fn decode_event_kind(value: &str) -> Result<DraftEventKind, DraftStoreError> {
    match value {
        "begun" => Ok(DraftEventKind::Begun),
        "appended" => Ok(DraftEventKind::Appended),
        "rebased" => Ok(DraftEventKind::Rebased),
        "committed" => Ok(DraftEventKind::Committed),
        "abandoned" => Ok(DraftEventKind::Abandoned),
        _ => Err(DraftStoreError::InvalidStoredValue("event kind")),
    }
}

fn u64_to_i64(value: u64) -> Result<i64, DraftStoreError> {
    i64::try_from(value).map_err(|_| DraftStoreError::CountOverflow)
}

fn i64_to_u64(value: i64, index: usize, name: &'static str) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| sql_conversion(index, name))
}

fn i64_to_u32(value: i64, index: usize, name: &'static str) -> rusqlite::Result<u32> {
    u32::try_from(value).map_err(|_| sql_conversion(index, name))
}

fn sql_uuid(bytes: Vec<u8>, index: usize, name: &'static str) -> rusqlite::Result<Uuid> {
    let bytes: [u8; 16] = bytes.try_into().map_err(|_| sql_conversion(index, name))?;
    Ok(Uuid::from_bytes(bytes))
}

fn sql_digest(bytes: Vec<u8>, index: usize, name: &'static str) -> rusqlite::Result<Sha256Digest> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| sql_conversion(index, name))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

fn decode_digest(name: &'static str, bytes: &[u8]) -> Result<Sha256Digest, DraftStoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DraftStoreError::InvalidStoredValue(name))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

struct AuditedEvent {
    sequence: u64,
    draft_id: DraftId,
    action_id: ActionId,
    request_sha256: Sha256Digest,
    kind: DraftEventKind,
    before_version: Option<u64>,
    after_version: u64,
    record: DraftRecord,
    occurred_at_ms: i64,
}

struct EventChainAudit {
    draft_id: DraftId,
    head: DraftRecord,
    previous: Option<DraftRecord>,
    last_sequence: Option<u64>,
}

impl EventChainAudit {
    fn push(&mut self, event: AuditedEvent) -> Result<(), DraftStoreError> {
        if event.draft_id != self.draft_id
            || event.record.draft_id != self.draft_id
            || event.record.updated_by_action_id != event.action_id
            || event.record.updated_at_ms != event.occurred_at_ms
            || event.record.version != event.after_version
            || !event.action_id.is_v7()
            || event.occurred_at_ms < 0
            || self
                .last_sequence
                .is_some_and(|previous| event.sequence <= previous)
        {
            return Err(DraftStoreError::LogicalIntegrity("draft event identity"));
        }
        let _ = event.request_sha256;
        validate_event_transition(self.previous.as_ref(), &event)?;
        self.last_sequence = Some(event.sequence);
        self.previous = Some(event.record);
        Ok(())
    }

    fn finish(self) -> Result<(), DraftStoreError> {
        if self.previous.as_ref() != Some(&self.head) {
            return Err(DraftStoreError::LogicalIntegrity(
                "draft head differs from final event",
            ));
        }
        Ok(())
    }
}

fn audit_event_chains(connection: &Connection) -> Result<(), DraftStoreError> {
    let draft_without_event: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM drafts AS d
            WHERE NOT EXISTS(
                SELECT 1 FROM draft_events AS e WHERE e.draft_id = d.draft_id
            )
         )",
        [],
        |row| row.get(0),
    )?;
    if draft_without_event {
        return Err(DraftStoreError::LogicalIntegrity(
            "draft without lifecycle event",
        ));
    }

    let mut statement = connection.prepare(
        "SELECT d.draft_id, d.task_id, d.path, d.base_workspace_revision,
                d.preimage_sha256, d.content_sha256, d.accepted_bytes,
                d.append_count, d.version, d.status, d.created_by_action_id,
                d.updated_by_action_id, d.created_at_ms, d.updated_at_ms,
                e.event_seq, e.draft_id, e.action_id, e.request_sha256,
                e.event_kind, e.before_version, e.after_version,
                e.record_json, e.occurred_at_ms
         FROM draft_events AS e
         JOIN drafts AS d ON d.draft_id = e.draft_id
         ORDER BY e.draft_id, e.event_seq",
    )?;
    let mut rows = statement.query([])?;
    let mut active: Option<EventChainAudit> = None;
    while let Some(row) = rows.next()? {
        let head = decode_draft_row(row)?;
        head.validate()?;
        let draft_id = DraftId::from_uuid(sql_uuid(row.get(15)?, 15, "event draft_id")?);
        let before_version = row
            .get::<_, Option<i64>>(19)?
            .map(|value| i64_to_u64(value, 19, "before_version"))
            .transpose()?;
        let record: DraftRecord = serde_json::from_str(&row.get::<_, String>(21)?)?;
        record.validate()?;
        let event = AuditedEvent {
            sequence: i64_to_u64(row.get(14)?, 14, "event_seq")?,
            draft_id,
            action_id: ActionId::from_uuid(sql_uuid(row.get(16)?, 16, "event action_id")?),
            request_sha256: sql_digest(row.get(17)?, 17, "event request_sha256")?,
            kind: decode_event_kind(&row.get::<_, String>(18)?)?,
            before_version,
            after_version: i64_to_u64(row.get(20)?, 20, "after_version")?,
            record,
            occurred_at_ms: row.get(22)?,
        };
        if active
            .as_ref()
            .is_some_and(|chain| chain.draft_id != event.draft_id)
        {
            active.take().expect("active chain").finish()?;
        }
        if active.is_none() {
            active = Some(EventChainAudit {
                draft_id: event.draft_id,
                head,
                previous: None,
                last_sequence: None,
            });
        } else if active.as_ref().is_some_and(|chain| chain.head != head) {
            return Err(DraftStoreError::LogicalIntegrity(
                "draft projection changed within event scan",
            ));
        }
        active.as_mut().expect("active chain").push(event)?;
    }
    if let Some(chain) = active {
        chain.finish()?;
    }
    Ok(())
}

fn validate_event_transition(
    previous: Option<&DraftRecord>,
    event: &AuditedEvent,
) -> Result<(), DraftStoreError> {
    let current = &event.record;
    let Some(previous) = previous else {
        if event.kind != DraftEventKind::Begun
            || event.before_version.is_some()
            || event.after_version != 1
            || current.version != 1
            || current.status != DraftStatus::Open
            || current.created_by_action_id != event.action_id
            || current.created_at_ms != event.occurred_at_ms
            || current.accepted_bytes != 0
            || current.append_count != 0
            || current.content_sha256 != Sha256Digest::hash(b"")
        {
            return Err(DraftStoreError::LogicalIntegrity("invalid begun event"));
        }
        return Ok(());
    };

    let expected_next_version = previous
        .version
        .checked_add(1)
        .ok_or(DraftStoreError::CountOverflow)?;
    if event.kind == DraftEventKind::Begun
        || event.before_version != Some(previous.version)
        || event.after_version != expected_next_version
        || previous.status != DraftStatus::Open
        || current.draft_id != previous.draft_id
        || current.task_id != previous.task_id
        || current.path != previous.path
        || current.preimage_sha256 != previous.preimage_sha256
        || current.created_by_action_id != previous.created_by_action_id
        || current.created_at_ms != previous.created_at_ms
    {
        return Err(DraftStoreError::LogicalIntegrity(
            "invalid common event transition",
        ));
    }

    let expected_append_count = previous
        .append_count
        .checked_add(1)
        .ok_or(DraftStoreError::CountOverflow)?;
    let valid = match event.kind {
        DraftEventKind::Appended => {
            current.status == DraftStatus::Open
                && current.base_workspace_revision == previous.base_workspace_revision
                && current.accepted_bytes > previous.accepted_bytes
                && current.append_count == expected_append_count
        }
        DraftEventKind::Rebased => {
            current.status == DraftStatus::Open
                && current.base_workspace_revision != previous.base_workspace_revision
                && same_retained_content(current, previous)
        }
        DraftEventKind::Committed => {
            current.status == DraftStatus::Committed
                && current.base_workspace_revision == previous.base_workspace_revision
                && same_retained_content(current, previous)
        }
        DraftEventKind::Abandoned => {
            current.status == DraftStatus::Abandoned
                && current.base_workspace_revision == previous.base_workspace_revision
                && same_retained_content(current, previous)
        }
        DraftEventKind::Begun => false,
    };
    if !valid {
        return Err(DraftStoreError::LogicalIntegrity(
            "invalid kind-specific event transition",
        ));
    }
    Ok(())
}

fn same_retained_content(left: &DraftRecord, right: &DraftRecord) -> bool {
    left.content_sha256 == right.content_sha256
        && left.accepted_bytes == right.accepted_bytes
        && left.append_count == right.append_count
}

fn audit_chunks(connection: &Connection) -> Result<(), DraftStoreError> {
    let aggregate_mismatch: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM drafts AS d
            WHERE d.append_count != (
                    SELECT count(*) FROM draft_chunks AS c WHERE c.draft_id = d.draft_id
                  )
               OR d.accepted_bytes != coalesce((
                    SELECT sum(c.byte_count) FROM draft_chunks AS c WHERE c.draft_id = d.draft_id
                  ), 0)
         )",
        [],
        |row| row.get(0),
    )?;
    if aggregate_mismatch {
        return Err(DraftStoreError::LogicalIntegrity(
            "draft chunk aggregate differs from head",
        ));
    }

    let mut statement = connection.prepare(
        "SELECT c.draft_id, c.ordinal, c.start_offset, c.byte_count,
                c.evidence_sha256, c.accepted_by_action_id, c.request_sha256,
                e.event_kind, e.request_sha256, e.record_json
         FROM draft_chunks AS c
         LEFT JOIN draft_events AS e ON e.action_id = c.accepted_by_action_id
         ORDER BY c.draft_id, c.ordinal",
    )?;
    let mut rows = statement.query([])?;
    let mut active_draft: Option<DraftId> = None;
    let mut expected_ordinal = 0_u32;
    let mut expected_offset = 0_u64;
    while let Some(row) = rows.next()? {
        let draft_id = DraftId::from_uuid(sql_uuid(row.get(0)?, 0, "chunk draft_id")?);
        if active_draft != Some(draft_id) {
            active_draft = Some(draft_id);
            expected_ordinal = 0;
            expected_offset = 0;
        }
        let ordinal = i64_to_u32(row.get(1)?, 1, "chunk ordinal")?;
        let start_offset = i64_to_u64(row.get(2)?, 2, "chunk start_offset")?;
        let byte_count = i64_to_u64(row.get(3)?, 3, "chunk byte_count")?;
        let evidence_sha256 = sql_digest(row.get(4)?, 4, "chunk evidence_sha256")?;
        let action_id = ActionId::from_uuid(sql_uuid(row.get(5)?, 5, "chunk accepted action")?);
        let request_sha256 = sql_digest(row.get(6)?, 6, "chunk request_sha256")?;
        let event_kind = row.get::<_, Option<String>>(7)?;
        let event_request = row.get::<_, Option<Vec<u8>>>(8)?;
        let event_record = row.get::<_, Option<String>>(9)?;
        let Some((event_kind, event_request, event_record)) = event_kind
            .zip(event_request)
            .zip(event_record)
            .map(|((event_kind, event_request), event_record)| {
                (event_kind, event_request, event_record)
            })
        else {
            return Err(DraftStoreError::LogicalIntegrity(
                "draft chunk lacks matching event",
            ));
        };
        let record: DraftRecord = serde_json::from_str(&event_record)?;
        record.validate()?;
        let end_offset = start_offset
            .checked_add(byte_count)
            .ok_or(DraftStoreError::CountOverflow)?;
        let _ = evidence_sha256;
        let event_append_count = ordinal
            .checked_add(1)
            .ok_or(DraftStoreError::CountOverflow)?;
        if !draft_id.is_v7()
            || !action_id.is_v7()
            || ordinal != expected_ordinal
            || start_offset != expected_offset
            || byte_count == 0
            || decode_event_kind(&event_kind)? != DraftEventKind::Appended
            || decode_digest("event request_sha256", &event_request)? != request_sha256
            || record.draft_id != draft_id
            || record.updated_by_action_id != action_id
            || record.append_count != event_append_count
            || record.accepted_bytes != end_offset
        {
            return Err(DraftStoreError::LogicalIntegrity(
                "draft chunk ordering or event linkage",
            ));
        }
        expected_ordinal = expected_ordinal
            .checked_add(1)
            .ok_or(DraftStoreError::CountOverflow)?;
        expected_offset = end_offset;
    }
    Ok(())
}

fn sql_conversion(index: usize, name: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        index,
        rusqlite::types::Type::Blob,
        Box::new(DraftStoreError::InvalidStoredValue(name)),
    )
}

#[derive(Debug, Error)]
pub enum DraftStoreError {
    #[error("SQLite operation failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON operation failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("draft database parent is not a directory: {0}")]
    InvalidParent(std::path::PathBuf),
    #[error("draft database application ID {application_id:#x} belongs to another application")]
    WrongApplicationId { application_id: i64 },
    #[error("draft database schema {current} is newer than this controller")]
    NewerSchema { current: i64 },
    #[error("draft store options are invalid")]
    InvalidOptions,
    #[error("draft request is invalid")]
    InvalidRequest,
    #[error("draft action {0} was reused for a different request")]
    ActionConflict(ActionId),
    #[error("task has reached its {maximum}-draft open limit")]
    OpenDraftLimit { maximum: u32 },
    #[error("an open draft already exists for task path {0}")]
    OpenPathConflict(String),
    #[error("draft {0} is unknown")]
    UnknownDraft(DraftId),
    #[error("draft is not in the required open lifecycle state")]
    InvalidTransition,
    #[error("draft version changed: expected current {expected}, supplied {actual}")]
    StaleVersion { expected: u64, actual: u64 },
    #[error("draft workspace revision changed: expected {expected}, supplied {actual}")]
    StaleWorkspaceRevision {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("draft offset changed: expected current {expected}, supplied {actual}")]
    StaleOffset { expected: u64, actual: u64 },
    #[error("draft projection changed concurrently")]
    ConcurrentUpdate,
    #[error("an empty draft cannot be committed")]
    EmptyCommit,
    #[error("draft count or offset overflowed the durable representation")]
    CountOverflow,
    #[error("draft database foreign-key check failed")]
    ForeignKeyViolation,
    #[error("draft SQLite integrity failed: {0}")]
    SqliteIntegrity(String),
    #[error("draft logical integrity failed: {0}")]
    LogicalIntegrity(&'static str),
    #[error("stored draft value is invalid: {0}")]
    InvalidStoredValue(&'static str),
}

#[cfg(test)]
mod tests {
    use super::{
        AppendDraft, BeginDraft, DraftEventKind, DraftStatus, DraftStore, DraftStoreError,
        DraftStoreOptions, DraftStoreOutcome, FinishDraft,
    };
    use local_ai_core::{ActionId, Sha256Digest, TaskId};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use tempfile::tempdir;

    fn begin(task_id: TaskId, action_id: ActionId) -> BeginDraft {
        BeginDraft {
            task_id,
            path: "src/generated.rs".into(),
            base_workspace_revision: Sha256Digest::hash(b"workspace-one"),
            preimage_sha256: None,
            action_id,
            request_sha256: Sha256Digest::hash(b"begin request"),
            occurred_at_ms: 100,
        }
    }

    #[test]
    fn lifecycle_is_restart_safe_idempotent_and_append_only() {
        let directory = tempdir().expect("temporary directory");
        let database = directory.path().join("drafts.db");
        let task_id = TaskId::new();
        let begin_action = ActionId::new();
        let request = begin(task_id, begin_action);
        let mut store = DraftStore::open(&database, 1).expect("open store");
        let first = store.begin(&request).expect("begin draft");
        assert!(!first.replayed());
        let draft = first.record().clone();
        let replay = store.begin(&request).expect("replay begin");
        assert!(replay.replayed());
        assert_eq!(replay.record(), &draft);
        let mut conflict = request.clone();
        conflict.request_sha256 = Sha256Digest::hash(b"different begin");
        assert!(matches!(
            store.begin(&conflict),
            Err(DraftStoreError::ActionConflict(action)) if action == begin_action
        ));

        let append_action = ActionId::new();
        let append = AppendDraft {
            draft_id: draft.draft_id,
            expected_version: draft.version,
            expected_offset: 0,
            expected_workspace_revision: draft.base_workspace_revision,
            evidence_sha256: Sha256Digest::hash(b"fn value() {}\n"),
            chunk_bytes: 14,
            content_sha256: Sha256Digest::hash(b"fn value() {}\n"),
            action_id: append_action,
            request_sha256: Sha256Digest::hash(b"append request"),
            occurred_at_ms: 200,
        };
        let appended = store.append(&append).expect("append");
        assert_eq!(appended.record().accepted_bytes, 14);
        assert_eq!(appended.record().version, 2);
        assert_eq!(store.chunks(draft.draft_id).expect("chunks").len(), 1);
        drop(store);

        let mut reopened = DraftStore::open(&database, 1).expect("reopen");
        assert_eq!(
            reopened.get(draft.draft_id).expect("get"),
            Some(appended.record().clone())
        );
        let replay = reopened.append(&append).expect("replay append");
        assert!(matches!(replay, DraftStoreOutcome::Replayed(_)));
        let event = reopened
            .event_by_action(append_action)
            .expect("event")
            .expect("append event");
        assert_eq!(event.kind, DraftEventKind::Appended);

        let finish = FinishDraft {
            draft_id: draft.draft_id,
            expected_version: replay.record().version,
            expected_workspace_revision: draft.base_workspace_revision,
            status: DraftStatus::Committed,
            action_id: ActionId::new(),
            request_sha256: Sha256Digest::hash(b"commit request"),
            occurred_at_ms: 300,
        };
        let committed = reopened.finish(&finish).expect("commit state");
        assert_eq!(committed.record().status, DraftStatus::Committed);
        assert_eq!(reopened.integrity_check().expect("integrity"), "ok");
        assert!(
            reopened
                .execute_for_test("DELETE FROM draft_events")
                .is_err()
        );
        assert!(
            reopened
                .execute_for_test("DELETE FROM draft_chunks")
                .is_err()
        );
    }

    #[test]
    fn stale_offset_version_revision_and_open_path_fail() {
        let directory = tempdir().expect("temporary directory");
        let mut store =
            DraftStore::open(directory.path().join("drafts.db"), 1).expect("open store");
        let task_id = TaskId::new();
        let request = begin(task_id, ActionId::new());
        let draft = store.begin(&request).expect("begin").record().clone();
        let duplicate = begin(task_id, ActionId::new());
        assert!(matches!(
            store.begin(&duplicate),
            Err(DraftStoreError::OpenPathConflict(_))
        ));
        let base = AppendDraft {
            draft_id: draft.draft_id,
            expected_version: draft.version,
            expected_offset: 0,
            expected_workspace_revision: draft.base_workspace_revision,
            evidence_sha256: Sha256Digest::hash(b"x"),
            chunk_bytes: 1,
            content_sha256: Sha256Digest::hash(b"x"),
            action_id: ActionId::new(),
            request_sha256: Sha256Digest::hash(b"append"),
            occurred_at_ms: 200,
        };
        let mut wrong = base.clone();
        wrong.expected_offset = 1;
        assert!(matches!(
            store.append(&wrong),
            Err(DraftStoreError::StaleOffset { .. })
        ));
        wrong = base.clone();
        wrong.expected_version = 2;
        assert!(matches!(
            store.append(&wrong),
            Err(DraftStoreError::StaleVersion { .. })
        ));
        wrong = base;
        wrong.expected_workspace_revision = Sha256Digest::hash(b"wrong revision");
        assert!(matches!(
            store.append(&wrong),
            Err(DraftStoreError::StaleWorkspaceRevision { .. })
        ));
        assert_eq!(store.get(draft.draft_id).expect("get"), Some(draft));
    }

    #[test]
    fn configured_open_limit_rejects_another_path_without_creating_a_partial_record() {
        let directory = tempdir().expect("temporary directory");
        let mut store = DraftStore::open_with_options(
            directory.path().join("drafts.db"),
            1,
            DraftStoreOptions {
                max_open_drafts_per_task: 1,
                ..DraftStoreOptions::default()
            },
        )
        .expect("open store");
        let task_id = TaskId::new();
        let first = store
            .begin(&begin(task_id, ActionId::new()))
            .expect("first draft")
            .record()
            .clone();
        let mut second = begin(task_id, ActionId::new());
        second.path = "src/another.rs".into();
        assert!(matches!(
            store.begin(&second),
            Err(DraftStoreError::OpenDraftLimit { maximum: 1 })
        ));
        assert_eq!(store.open_for_task(task_id).expect("open drafts"), [first]);
        assert_eq!(store.integrity_check().expect("integrity"), "ok");
    }

    #[test]
    fn concurrent_compare_and_swap_appends_admit_exactly_one_winner() {
        let directory = tempdir().expect("temporary directory");
        let database = directory.path().join("drafts.db");
        let mut store = DraftStore::open(&database, 1).expect("open store");
        let draft = store
            .begin(&begin(TaskId::new(), ActionId::new()))
            .expect("begin")
            .record()
            .clone();
        drop(store);
        let barrier = Arc::new(Barrier::new(2));
        let workers = [b"left".as_slice(), b"right".as_slice()].map(|content| {
            let database = database.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut store = DraftStore::open(database, 1).expect("worker store");
                let request = AppendDraft {
                    draft_id: draft.draft_id,
                    expected_version: draft.version,
                    expected_offset: 0,
                    expected_workspace_revision: draft.base_workspace_revision,
                    evidence_sha256: Sha256Digest::hash(content),
                    chunk_bytes: u64::try_from(content.len()).expect("chunk length"),
                    content_sha256: Sha256Digest::hash(content),
                    action_id: ActionId::new(),
                    request_sha256: Sha256Digest::hash(&[content, b" request"].concat()),
                    occurred_at_ms: 200,
                };
                barrier.wait();
                match store.append(&request) {
                    Ok(DraftStoreOutcome::Applied(_)) => true,
                    Err(DraftStoreError::StaleVersion { .. }) => false,
                    other => panic!("unexpected concurrent outcome: {other:?}"),
                }
            })
        });
        let outcomes = workers.map(|worker| worker.join().expect("worker join"));
        assert_eq!(outcomes.into_iter().filter(|won| *won).count(), 1);

        let reopened = DraftStore::open(&database, 1).expect("reopen");
        let head = reopened.get(draft.draft_id).expect("head").expect("draft");
        assert_eq!(head.version, 2);
        assert_eq!(head.append_count, 1);
        assert_eq!(reopened.chunks(draft.draft_id).expect("chunks").len(), 1);
    }

    fn appended_store(database: &std::path::Path) -> DraftStore {
        let mut store = DraftStore::open(database, 1).expect("open audit store");
        let draft = store
            .begin(&begin(TaskId::new(), ActionId::new()))
            .expect("begin audit draft")
            .record()
            .clone();
        store
            .append(&AppendDraft {
                draft_id: draft.draft_id,
                expected_version: draft.version,
                expected_offset: 0,
                expected_workspace_revision: draft.base_workspace_revision,
                evidence_sha256: Sha256Digest::hash(b"audit bytes"),
                chunk_bytes: 11,
                content_sha256: Sha256Digest::hash(b"audit bytes"),
                action_id: ActionId::new(),
                request_sha256: Sha256Digest::hash(b"audit append"),
                occurred_at_ms: 200,
            })
            .expect("append audit draft");
        assert_eq!(store.integrity_check().expect("valid audit"), "ok");
        store
    }

    #[test]
    fn logical_integrity_detects_event_projection_and_chunk_tampering() {
        let directory = tempdir().expect("temporary directory");

        let event_database = directory.path().join("event.db");
        let event_store = appended_store(&event_database);
        event_store
            .execute_for_test(
                "DROP TRIGGER draft_events_reject_update;
                 UPDATE draft_events SET event_kind = 'abandoned'
                 WHERE event_kind = 'begun';",
            )
            .expect("tamper event");
        assert!(matches!(
            event_store.integrity_check(),
            Err(DraftStoreError::LogicalIntegrity(_))
        ));

        let projection_database = directory.path().join("projection.db");
        let projection_store = appended_store(&projection_database);
        projection_store
            .execute_for_test("UPDATE drafts SET version = version + 1")
            .expect("tamper projection");
        assert!(matches!(
            projection_store.integrity_check(),
            Err(DraftStoreError::LogicalIntegrity(_))
        ));

        let chunk_database = directory.path().join("chunk.db");
        let chunk_store = appended_store(&chunk_database);
        chunk_store
            .execute_for_test(
                "DROP TRIGGER draft_chunks_reject_update;
                 UPDATE draft_chunks SET start_offset = 1;",
            )
            .expect("tamper chunk");
        assert!(matches!(
            chunk_store.integrity_check(),
            Err(DraftStoreError::LogicalIntegrity(_))
        ));
    }
}
