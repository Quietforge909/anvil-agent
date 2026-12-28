use local_ai_core::{
    ActionId, CorrelationId, EventId, IdempotencyKey, ProducerIdentity, RetrySafety, SchemaVersion,
    SessionId, Sha256Digest,
};
use rusqlite::{Connection, MAIN_DB, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use uuid::Uuid;

const APPLICATION_ID: i64 = 0x4c_41_49_31;
const SCHEMA_VERSION: i64 = 2;

const MIGRATION_1: &str = r"
CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE events (
    event_seq INTEGER PRIMARY KEY,
    event_id BLOB NOT NULL UNIQUE CHECK(length(event_id) = 16),
    session_id BLOB NOT NULL CHECK(length(session_id) = 16),
    correlation_id BLOB NOT NULL CHECK(length(correlation_id) = 16),
    event_kind TEXT NOT NULL CHECK(length(event_kind) BETWEEN 1 AND 128),
    schema_major INTEGER NOT NULL CHECK(schema_major BETWEEN 0 AND 65535),
    schema_minor INTEGER NOT NULL CHECK(schema_minor BETWEEN 0 AND 65535),
    occurred_at_ms INTEGER NOT NULL,
    producer_json TEXT NOT NULL CHECK(json_valid(producer_json)),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
    evidence_sha256 BLOB CHECK(evidence_sha256 IS NULL OR length(evidence_sha256) = 32)
) STRICT;

CREATE INDEX events_by_session_seq ON events(session_id, event_seq);
CREATE INDEX events_by_kind_seq ON events(event_kind, event_seq);

CREATE TABLE idempotency (
    idempotency_key BLOB PRIMARY KEY CHECK(length(idempotency_key) = 16),
    request_sha256 BLOB NOT NULL CHECK(length(request_sha256) = 32),
    event_seq INTEGER NOT NULL REFERENCES events(event_seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE actions (
    action_id BLOB PRIMARY KEY CHECK(length(action_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK(length(idempotency_key) = 16),
    request_sha256 BLOB NOT NULL CHECK(length(request_sha256) = 32),
    retry_safety TEXT NOT NULL CHECK(retry_safety IN ('idempotent', 'requires_reconciliation')),
    state TEXT NOT NULL CHECK(state IN ('prepared', 'running', 'settled')),
    attempt_count INTEGER NOT NULL CHECK(attempt_count >= 0),
    prepared_at_ms INTEGER NOT NULL,
    started_at_ms INTEGER,
    settled_event_seq INTEGER REFERENCES events(event_seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE session_projection (
    session_id BLOB PRIMARY KEY CHECK(length(session_id) = 16),
    event_count INTEGER NOT NULL CHECK(event_count >= 0),
    last_event_seq INTEGER NOT NULL REFERENCES events(event_seq),
    last_occurred_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER events_reject_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;

CREATE TRIGGER events_reject_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;
";

const MIGRATION_2: &str = r"
CREATE TABLE action_requests (
    action_id BLOB PRIMARY KEY REFERENCES actions(action_id)
        CHECK(length(action_id) = 16),
    request_sha256 BLOB NOT NULL CHECK(length(request_sha256) = 32),
    request_json TEXT NOT NULL CHECK(json_valid(request_json))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER action_requests_reject_update
BEFORE UPDATE ON action_requests
BEGIN
    SELECT RAISE(ABORT, 'action requests are immutable');
END;

CREATE TRIGGER action_requests_reject_delete
BEFORE DELETE ON action_requests
BEGIN
    SELECT RAISE(ABORT, 'action requests are immutable');
END;
";

#[derive(Clone, Debug)]
pub struct AppendEvent {
    pub event_id: EventId,
    pub session_id: SessionId,
    pub correlation_id: CorrelationId,
    pub event_kind: String,
    pub schema: SchemaVersion,
    pub occurred_at_ms: i64,
    pub producer: ProducerIdentity,
    pub payload: Value,
    pub evidence_sha256: Option<Sha256Digest>,
    pub idempotency_key: IdempotencyKey,
    pub request_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendOutcome {
    Appended { event_seq: i64 },
    Replayed { event_seq: i64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionPreparation {
    Ready,
    Settled {
        event_seq: i64,
    },
    RecoveryRequired {
        retry_safety: RetrySafety,
        attempt_count: u64,
    },
}

impl AppendOutcome {
    #[must_use]
    pub const fn event_seq(self) -> i64 {
        match self {
            Self::Appended { event_seq } | Self::Replayed { event_seq } => event_seq,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredEvent {
    pub event_seq: i64,
    pub event_id: EventId,
    pub session_id: SessionId,
    pub correlation_id: CorrelationId,
    pub event_kind: String,
    pub schema: SchemaVersion,
    pub occurred_at_ms: i64,
    pub producer: ProducerIdentity,
    pub payload: Value,
    pub evidence_sha256: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredActionRequest {
    pub action_id: ActionId,
    pub request_sha256: Sha256Digest,
    pub request: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionProjection {
    pub event_count: i64,
    pub last_event_seq: i64,
    pub last_occurred_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntegrityReport {
    pub sqlite_version: String,
    pub result: String,
    pub foreign_key_violations: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointReport {
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

pub struct Ledger {
    connection: Connection,
    max_event_json_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LedgerOptions {
    pub busy_timeout: Duration,
    pub max_event_json_bytes: usize,
}

impl Default for LedgerOptions {
    fn default() -> Self {
        Self {
            busy_timeout: Duration::from_secs(5),
            max_event_json_bytes: 1024 * 1024,
        }
    }
}

struct RawActionState {
    action_id: Vec<u8>,
    request_sha256: Vec<u8>,
    retry_safety: String,
    state: String,
    attempt_count: i64,
    settled_event_seq: Option<i64>,
}

impl Ledger {
    /// Observe the exact existing controller ledger without migrations,
    /// checkpointing, database creation, or writable SQLite authority.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let options = LedgerOptions::default();
        let connection = Connection::open_with_flags(path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        connection.busy_timeout(options.busy_timeout)?;
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        let application_id: i64 = connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
        if application_id != APPLICATION_ID { return Err(LedgerError::WrongApplicationId { application_id }); }
        let current: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if current != SCHEMA_VERSION { return Err(LedgerError::ReadOnlySchema { current, required: SCHEMA_VERSION }); }
        Ok(Self { connection, max_event_json_bytes: options.max_event_json_bytes })
    }

    /// Open a ledger using the default bounded options and apply migrations.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the database cannot be opened, identified,
    /// configured, or migrated safely.
    pub fn open(path: impl AsRef<Path>, migration_time_ms: i64) -> Result<Self, LedgerError> {
        Self::open_with_options(path, migration_time_ms, LedgerOptions::default())
    }

    /// Open a ledger with explicit resource and contention limits.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] for invalid options or parent paths, `SQLite`
    /// failures, an unexpected application identity, or migration failure.
    pub fn open_with_options(
        path: impl AsRef<Path>,
        migration_time_ms: i64,
        options: LedgerOptions,
    ) -> Result<Self, LedgerError> {
        if options.busy_timeout.is_zero() || options.max_event_json_bytes == 0 {
            return Err(LedgerError::InvalidOptions);
        }
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.is_dir()
        {
            return Err(LedgerError::InvalidParent(parent.to_owned()));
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
            return Err(LedgerError::WrongApplicationId { application_id });
        }

        apply_migrations(&mut connection, migration_time_ms)?;
        Ok(Self {
            connection,
            max_event_json_bytes: options.max_event_json_bytes,
        })
    }

    /// Durably prepare an action or report its prior idempotent state.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] for database failure, invalid stored state, or
    /// reuse of an idempotency key for a different request.
    pub fn prepare_action(
        &mut self,
        action_id: ActionId,
        idempotency_key: IdempotencyKey,
        request_sha256: Sha256Digest,
        retry_safety: RetrySafety,
        prepared_at_ms: i64,
    ) -> Result<ActionPreparation, LedgerError> {
        self.prepare_action_internal(
            action_id,
            idempotency_key,
            request_sha256,
            retry_safety,
            prepared_at_ms,
            None,
        )
    }

    /// Durably prepare an action and retain its exact structured request.
    ///
    /// The serialized request must match `request_sha256`. This lets later
    /// verification prove which exact tool, arguments, grant, and retry contract
    /// produced a settled observation instead of trusting a digest with no
    /// inspectable preimage.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] for serialization or database failure, a request
    /// digest mismatch, invalid stored state, or conflicting idempotency reuse.
    pub fn prepare_action_with_request(
        &mut self,
        action_id: ActionId,
        idempotency_key: IdempotencyKey,
        request_sha256: Sha256Digest,
        retry_safety: RetrySafety,
        prepared_at_ms: i64,
        request: &Value,
    ) -> Result<ActionPreparation, LedgerError> {
        let request_json = serde_json::to_string(request)?;
        let actual = Sha256Digest::hash(request_json.as_bytes());
        if actual != request_sha256 {
            return Err(LedgerError::ActionRequestDigestMismatch);
        }
        self.prepare_action_internal(
            action_id,
            idempotency_key,
            request_sha256,
            retry_safety,
            prepared_at_ms,
            Some(&request_json),
        )
    }

    fn prepare_action_internal(
        &mut self,
        action_id: ActionId,
        idempotency_key: IdempotencyKey,
        request_sha256: Sha256Digest,
        retry_safety: RetrySafety,
        prepared_at_ms: i64,
        request_json: Option<&str>,
    ) -> Result<ActionPreparation, LedgerError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior: Option<RawActionState> = transaction
            .query_row(
                "SELECT action_id, request_sha256, retry_safety, state,
                        attempt_count, settled_event_seq
                 FROM actions WHERE idempotency_key = ?1",
                [idempotency_key.as_bytes().as_slice()],
                |row| {
                    Ok(RawActionState {
                        action_id: row.get(0)?,
                        request_sha256: row.get(1)?,
                        retry_safety: row.get(2)?,
                        state: row.get(3)?,
                        attempt_count: row.get(4)?,
                        settled_event_seq: row.get(5)?,
                    })
                },
            )
            .optional()?;
        if let Some(prior) = prior {
            if prior.action_id.as_slice() != action_id.as_bytes()
                || prior.request_sha256.as_slice() != request_sha256.as_bytes()
                || prior.retry_safety != encode_retry_safety(retry_safety)
            {
                return Err(LedgerError::IdempotencyConflict {
                    key: idempotency_key,
                });
            }
            if let Some(request_json) = request_json {
                let retained: Option<String> = transaction
                    .query_row(
                        "SELECT request_json FROM action_requests WHERE action_id = ?1",
                        [action_id.as_bytes().as_slice()],
                        |row| row.get(0),
                    )
                    .optional()?;
                if retained.as_deref() != Some(request_json) {
                    return Err(LedgerError::ActionRequestConflict { action_id });
                }
            }
            let outcome = match prior.state.as_str() {
                "prepared" => ActionPreparation::Ready,
                "running" => ActionPreparation::RecoveryRequired {
                    retry_safety,
                    attempt_count: u64::try_from(prior.attempt_count)
                        .map_err(|_| LedgerError::InvalidStoredValue("attempt_count"))?,
                },
                "settled" => ActionPreparation::Settled {
                    event_seq: prior
                        .settled_event_seq
                        .ok_or(LedgerError::InvalidStoredValue("settled_event_seq"))?,
                },
                _ => return Err(LedgerError::InvalidStoredValue("action_state")),
            };
            transaction.commit()?;
            return Ok(outcome);
        }

        transaction.execute(
            "INSERT INTO actions(
                action_id, idempotency_key, request_sha256, retry_safety, state,
                attempt_count, prepared_at_ms
             ) VALUES (?1, ?2, ?3, ?4, 'prepared', 0, ?5)",
            params![
                action_id.as_bytes().as_slice(),
                idempotency_key.as_bytes().as_slice(),
                request_sha256.as_bytes().as_slice(),
                encode_retry_safety(retry_safety),
                prepared_at_ms,
            ],
        )?;
        if let Some(request_json) = request_json {
            transaction.execute(
                "INSERT INTO action_requests(action_id, request_sha256, request_json)
                 VALUES (?1, ?2, ?3)",
                params![
                    action_id.as_bytes().as_slice(),
                    request_sha256.as_bytes().as_slice(),
                    request_json,
                ],
            )?;
        }
        transaction.commit()?;
        Ok(ActionPreparation::Ready)
    }

    /// Transition one prepared action to running and record its attempt.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when `SQLite` fails or the action is not currently
    /// in the prepared state.
    pub fn mark_action_running(
        &mut self,
        action_id: ActionId,
        started_at_ms: i64,
    ) -> Result<(), LedgerError> {
        let changed = self.connection.execute(
            "UPDATE actions
             SET state = 'running', started_at_ms = ?2, attempt_count = attempt_count + 1
             WHERE action_id = ?1 AND state = 'prepared'",
            params![action_id.as_bytes().as_slice(), started_at_ms],
        )?;
        if changed != 1 {
            return Err(LedgerError::ActionNotPrepared { action_id });
        }
        Ok(())
    }

    /// Explicitly return an interrupted, retry-safe action to prepared state.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the action is unknown, is not running,
    /// requires reconciliation, contains invalid state, or storage fails.
    pub fn recover_action(&mut self, action_id: ActionId) -> Result<(), LedgerError> {
        let prior: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT retry_safety, state FROM actions WHERE action_id = ?1",
                [action_id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((retry, state)) = prior else {
            return Err(LedgerError::UnknownAction { action_id });
        };
        let retry_safety = decode_retry_safety(&retry)?;
        if state != "running" {
            return Err(LedgerError::ActionNotRunning { action_id });
        }
        if !retry_safety.permits_explicit_recovery() {
            return Err(LedgerError::ReconciliationRequired { action_id });
        }
        let changed = self.connection.execute(
            "UPDATE actions SET state = 'prepared' WHERE action_id = ?1 AND state = 'running'",
            [action_id.as_bytes().as_slice()],
        )?;
        if changed != 1 {
            return Err(LedgerError::ActionNotRunning { action_id });
        }
        Ok(())
    }

    /// Atomically settle an action and append its evidence-bearing event.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when validation, serialization, storage, or the
    /// required action-state transition fails.
    pub fn settle_action(
        &mut self,
        action_id: ActionId,
        event: &AppendEvent,
    ) -> Result<AppendOutcome, LedgerError> {
        self.append_internal(event, Some(action_id))
    }

    /// Append one event and update its projection in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when validation, serialization, idempotency, or
    /// durable storage fails.
    pub fn append(&mut self, event: &AppendEvent) -> Result<AppendOutcome, LedgerError> {
        self.append_internal(event, None)
    }

    fn serialize_event_json(&self, event: &AppendEvent) -> Result<(String, String), LedgerError> {
        let producer_json = serde_json::to_string(&event.producer)?;
        let payload_json = serde_json::to_string(&event.payload)?;
        let actual = event
            .event_kind
            .len()
            .checked_add(producer_json.len())
            .and_then(|total| total.checked_add(payload_json.len()))
            .ok_or(LedgerError::EventTooLarge {
                actual: usize::MAX,
                limit: self.max_event_json_bytes,
            })?;
        if actual > self.max_event_json_bytes {
            return Err(LedgerError::EventTooLarge {
                actual,
                limit: self.max_event_json_bytes,
            });
        }
        Ok((producer_json, payload_json))
    }

    fn append_internal(
        &mut self,
        event: &AppendEvent,
        action_id: Option<ActionId>,
    ) -> Result<AppendOutcome, LedgerError> {
        validate_event(event)?;
        let (producer_json, payload_json) = self.serialize_event_json(event)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let prior: Option<(Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT request_sha256, event_seq FROM idempotency WHERE idempotency_key = ?1",
                [event.idempotency_key.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((prior_digest, event_seq)) = prior {
            if prior_digest.as_slice() != event.request_sha256.as_bytes() {
                return Err(LedgerError::IdempotencyConflict {
                    key: event.idempotency_key,
                });
            }
            transaction.commit()?;
            return Ok(AppendOutcome::Replayed { event_seq });
        }

        transaction.execute(
            "INSERT INTO events(
                event_id, session_id, correlation_id, event_kind, schema_major,
                schema_minor, occurred_at_ms, producer_json, payload_json,
                evidence_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.event_id.as_bytes().as_slice(),
                event.session_id.as_bytes().as_slice(),
                event.correlation_id.as_bytes().as_slice(),
                event.event_kind,
                i64::from(event.schema.major),
                i64::from(event.schema.minor),
                event.occurred_at_ms,
                producer_json,
                payload_json,
                event
                    .evidence_sha256
                    .map(|digest| digest.as_bytes().to_vec()),
            ],
        )?;
        let event_seq = transaction.last_insert_rowid();
        transaction.execute(
            "INSERT INTO idempotency(idempotency_key, request_sha256, event_seq)
             VALUES (?1, ?2, ?3)",
            params![
                event.idempotency_key.as_bytes().as_slice(),
                event.request_sha256.as_bytes().as_slice(),
                event_seq,
            ],
        )?;
        transaction.execute(
            "INSERT INTO session_projection(
                session_id, event_count, last_event_seq, last_occurred_at_ms
             ) VALUES (?1, 1, ?2, ?3)
             ON CONFLICT(session_id) DO UPDATE SET
                event_count = event_count + 1,
                last_event_seq = excluded.last_event_seq,
                last_occurred_at_ms = excluded.last_occurred_at_ms",
            params![
                event.session_id.as_bytes().as_slice(),
                event_seq,
                event.occurred_at_ms
            ],
        )?;
        if let Some(action_id) = action_id {
            let changed = transaction.execute(
                "UPDATE actions
                 SET state = 'settled', settled_event_seq = ?4
                 WHERE action_id = ?1 AND idempotency_key = ?2 AND request_sha256 = ?3
                   AND state IN ('prepared', 'running')",
                params![
                    action_id.as_bytes().as_slice(),
                    event.idempotency_key.as_bytes().as_slice(),
                    event.request_sha256.as_bytes().as_slice(),
                    event_seq,
                ],
            )?;
            if changed != 1 {
                return Err(LedgerError::ActionCannotSettle { action_id });
            }
        }
        transaction.commit()?;
        Ok(AppendOutcome::Appended { event_seq })
    }

    /// Read and decode an event by its monotonic sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the query fails or stored data violates the
    /// event contract.
    pub fn get(&self, event_seq: i64) -> Result<Option<StoredEvent>, LedgerError> {
        self.connection
            .query_row(
                "SELECT event_id, session_id, correlation_id, event_kind,
                        schema_major, schema_minor, occurred_at_ms, producer_json,
                        payload_json, evidence_sha256
                 FROM events WHERE event_seq = ?1",
                [event_seq],
                |row| {
                    Ok(RawStoredEvent {
                        event_id: row.get(0)?,
                        session_id: row.get(1)?,
                        correlation_id: row.get(2)?,
                        event_kind: row.get(3)?,
                        schema_major: row.get(4)?,
                        schema_minor: row.get(5)?,
                        occurred_at_ms: row.get(6)?,
                        producer_json: row.get(7)?,
                        payload_json: row.get(8)?,
                        evidence_sha256: row.get(9)?,
                    })
                },
            )
            .optional()?
            .map(|raw| raw.decode(event_seq))
            .transpose()
    }

    /// Read the immutable structured request retained for an action.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the query fails, stored identifiers are
    /// malformed, JSON cannot be decoded, or the retained request no longer
    /// hashes to its recorded digest.
    pub fn action_request(
        &self,
        action_id: ActionId,
    ) -> Result<Option<StoredActionRequest>, LedgerError> {
        let raw: Option<(Vec<u8>, Vec<u8>, String)> = self
            .connection
            .query_row(
                "SELECT action_id, request_sha256, request_json
                 FROM action_requests WHERE action_id = ?1",
                [action_id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((stored_action_id, stored_digest, request_json)) = raw else {
            return Ok(None);
        };
        let stored_action_id = ActionId::from_uuid(decode_uuid("action_id", &stored_action_id)?);
        if stored_action_id != action_id {
            return Err(LedgerError::InvalidStoredValue("action_id"));
        }
        let request_sha256 = decode_digest("request_sha256", &stored_digest)?;
        if Sha256Digest::hash(request_json.as_bytes()) != request_sha256 {
            return Err(LedgerError::ActionRequestDigestMismatch);
        }
        Ok(Some(StoredActionRequest {
            action_id,
            request_sha256,
            request: serde_json::from_str(&request_json)?,
        }))
    }

    /// Read the immutable request for one interrupted action that explicitly
    /// requires tool-specific reconciliation.
    ///
    /// This query is fail-closed: prepared, settled, retry-safe, unknown, and
    /// request-less actions are rejected. A caller may use the returned exact
    /// request to inspect external state, but only [`Self::settle_action`] can
    /// atomically bind a resulting observation to the original request.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the action is unknown or not running, does
    /// not require reconciliation, has no retained request, contains invalid
    /// state, or cannot be decoded.
    pub fn running_reconciliation_request(
        &self,
        action_id: ActionId,
    ) -> Result<StoredActionRequest, LedgerError> {
        let prior: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT retry_safety, state FROM actions WHERE action_id = ?1",
                [action_id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((retry, state)) = prior else {
            return Err(LedgerError::UnknownAction { action_id });
        };
        if state != "running" {
            return Err(LedgerError::ActionNotRunning { action_id });
        }
        if decode_retry_safety(&retry)? != RetrySafety::RequiresReconciliation {
            return Err(LedgerError::ActionDoesNotRequireReconciliation { action_id });
        }
        self.action_request(action_id)?
            .ok_or(LedgerError::MissingActionRequest { action_id })
    }

    /// Resolve the immutable settlement event for one action.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the action query or event decode fails, or a
    /// settled action refers to a missing event.
    pub fn settled_action_event(
        &self,
        action_id: ActionId,
    ) -> Result<Option<StoredEvent>, LedgerError> {
        let event_seq: Option<i64> = self
            .connection
            .query_row(
                "SELECT settled_event_seq FROM actions
                 WHERE action_id = ?1 AND state = 'settled'",
                [action_id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(event_seq) = event_seq else {
            return Ok(None);
        };
        self.get(event_seq)?.map_or_else(
            || {
                Err(LedgerError::MissingSettledEvent {
                    action_id,
                    event_seq,
                })
            },
            |event| Ok(Some(event)),
        )
    }

    /// Resolve the event associated with a matching idempotent request.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query or decode failure, or when the key was
    /// previously bound to a different request digest.
    pub fn idempotency_event(
        &self,
        key: IdempotencyKey,
        request_sha256: Sha256Digest,
    ) -> Result<Option<StoredEvent>, LedgerError> {
        let prior: Option<(Vec<u8>, i64)> = self
            .connection
            .query_row(
                "SELECT request_sha256, event_seq FROM idempotency WHERE idempotency_key = ?1",
                [key.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((prior_digest, event_seq)) = prior else {
            return Ok(None);
        };
        if prior_digest.as_slice() != request_sha256.as_bytes() {
            return Err(LedgerError::IdempotencyConflict { key });
        }
        self.get(event_seq)
    }

    /// Read the current projection for a session.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when `SQLite` cannot query or decode the row.
    pub fn session_projection(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionProjection>, LedgerError> {
        self.connection
            .query_row(
                "SELECT event_count, last_event_seq, last_occurred_at_ms
                 FROM session_projection WHERE session_id = ?1",
                [session_id.as_bytes().as_slice()],
                |row| {
                    Ok(SessionProjection {
                        event_count: row.get(0)?,
                        last_event_seq: row.get(1)?,
                        last_occurred_at_ms: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Run `SQLite` integrity and foreign-key checks.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when a check cannot run or its violation count
    /// overflows the host representation.
    pub fn integrity_check(&self) -> Result<IntegrityReport, LedgerError> {
        let result = self
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        let sqlite_version = self
            .connection
            .query_row("SELECT sqlite_version()", [], |row| row.get(0))?;
        let mut statement = self.connection.prepare("PRAGMA foreign_key_check")?;
        let mut rows = statement.query([])?;
        let mut foreign_key_violations = 0_usize;
        while rows.next()?.is_some() {
            foreign_key_violations = foreign_key_violations
                .checked_add(1)
                .ok_or(LedgerError::CountOverflow)?;
        }
        Ok(IntegrityReport {
            sqlite_version,
            result,
            foreign_key_violations,
        })
    }

    /// Checkpoint the write-ahead log and truncate it when no reader is busy.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when `SQLite` fails or an active reader prevents a
    /// complete checkpoint.
    pub fn checkpoint_truncate(&self) -> Result<CheckpointReport, LedgerError> {
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
            self.connection
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
        if busy != 0 {
            return Err(LedgerError::CheckpointBusy {
                log_frames,
                checkpointed_frames,
            });
        }
        Ok(CheckpointReport {
            log_frames,
            checkpointed_frames,
        })
    }

    /// Create a non-overwriting `SQLite` backup and verify its integrity.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the destination already exists, backup I/O
    /// fails, or the restored database does not pass its integrity check.
    pub fn backup_to(&self, destination: impl AsRef<Path>) -> Result<(), LedgerError> {
        let destination = destination.as_ref();
        if destination.exists() {
            return Err(LedgerError::BackupExists(destination.to_owned()));
        }
        self.connection.backup(MAIN_DB, destination, None)?;
        let restored = Connection::open_with_flags(
            destination,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let result: String = restored.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if result != "ok" {
            return Err(LedgerError::BackupIntegrity { result });
        }
        Ok(())
    }

    #[cfg(test)]
    fn execute_for_test(&self, sql: &str) -> Result<(), rusqlite::Error> {
        self.connection.execute_batch(sql)
    }
}

fn apply_migrations(
    connection: &mut Connection,
    migration_time_ms: i64,
) -> Result<(), LedgerError> {
    let current: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if current > SCHEMA_VERSION {
        return Err(LedgerError::NewerSchema { current });
    }
    if current == 0 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_1)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (1, 'initial-ledger', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 1_i64)?;
        transaction.commit()?;
    }
    if current < 2 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_2)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (2, 'retain-action-requests', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        transaction.commit()?;
    }
    Ok(())
}

fn validate_event(event: &AppendEvent) -> Result<(), LedgerError> {
    if event.event_kind.is_empty() || event.event_kind.len() > 128 {
        return Err(LedgerError::InvalidEventKind);
    }
    if event.event_kind.bytes().any(|byte| {
        !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-'))
    }) {
        return Err(LedgerError::InvalidEventKind);
    }
    Ok(())
}

const fn encode_retry_safety(value: RetrySafety) -> &'static str {
    match value {
        RetrySafety::Idempotent => "idempotent",
        RetrySafety::RequiresReconciliation => "requires_reconciliation",
    }
}

fn decode_retry_safety(value: &str) -> Result<RetrySafety, LedgerError> {
    match value {
        "idempotent" => Ok(RetrySafety::Idempotent),
        "requires_reconciliation" => Ok(RetrySafety::RequiresReconciliation),
        _ => Err(LedgerError::InvalidStoredValue("retry_safety")),
    }
}

struct RawStoredEvent {
    event_id: Vec<u8>,
    session_id: Vec<u8>,
    correlation_id: Vec<u8>,
    event_kind: String,
    schema_major: i64,
    schema_minor: i64,
    occurred_at_ms: i64,
    producer_json: String,
    payload_json: String,
    evidence_sha256: Option<Vec<u8>>,
}

impl RawStoredEvent {
    fn decode(self, event_seq: i64) -> Result<StoredEvent, LedgerError> {
        Ok(StoredEvent {
            event_seq,
            event_id: EventId::from_uuid(decode_uuid("event_id", &self.event_id)?),
            session_id: SessionId::from_uuid(decode_uuid("session_id", &self.session_id)?),
            correlation_id: CorrelationId::from_uuid(decode_uuid(
                "correlation_id",
                &self.correlation_id,
            )?),
            event_kind: self.event_kind,
            schema: SchemaVersion {
                major: u16::try_from(self.schema_major)
                    .map_err(|_| LedgerError::InvalidStoredValue("schema_major"))?,
                minor: u16::try_from(self.schema_minor)
                    .map_err(|_| LedgerError::InvalidStoredValue("schema_minor"))?,
            },
            occurred_at_ms: self.occurred_at_ms,
            producer: serde_json::from_str(&self.producer_json)?,
            payload: serde_json::from_str(&self.payload_json)?,
            evidence_sha256: self
                .evidence_sha256
                .map(|bytes| decode_digest("evidence_sha256", &bytes))
                .transpose()?,
        })
    }
}

fn decode_uuid(name: &'static str, bytes: &[u8]) -> Result<Uuid, LedgerError> {
    Uuid::from_slice(bytes).map_err(|_| LedgerError::InvalidStoredValue(name))
}

fn decode_digest(name: &'static str, bytes: &[u8]) -> Result<Sha256Digest, LedgerError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| LedgerError::InvalidStoredValue(name))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("SQLite operation failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON operation failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("database parent is not a directory: {0}")]
    InvalidParent(std::path::PathBuf),
    #[error("database application ID {application_id:#x} belongs to another application")]
    WrongApplicationId { application_id: i64 },
    #[error("database schema {current} is newer than this controller")]
    NewerSchema { current: i64 },
    #[error("read-only ledger schema {current} does not match required schema {required}; no migration was performed")]
    ReadOnlySchema { current: i64, required: i64 },
    #[error("event kind must be 1-128 canonical lowercase ASCII characters")]
    InvalidEventKind,
    #[error("ledger options must have a nonzero busy timeout and event JSON limit")]
    InvalidOptions,
    #[error("event JSON is {actual} bytes, exceeding the configured {limit}-byte limit")]
    EventTooLarge { actual: usize, limit: usize },
    #[error("idempotency key {key} was reused for a different request")]
    IdempotencyConflict { key: IdempotencyKey },
    #[error("structured action request does not match its recorded digest")]
    ActionRequestDigestMismatch,
    #[error("action {action_id} was prepared without the same retained request")]
    ActionRequestConflict { action_id: ActionId },
    #[error("action {action_id} is not prepared")]
    ActionNotPrepared { action_id: ActionId },
    #[error("action {action_id} is not running")]
    ActionNotRunning { action_id: ActionId },
    #[error("action {action_id} is unknown")]
    UnknownAction { action_id: ActionId },
    #[error("action {action_id} requires reconciliation before another attempt")]
    ReconciliationRequired { action_id: ActionId },
    #[error("action {action_id} does not use the reconciliation retry contract")]
    ActionDoesNotRequireReconciliation { action_id: ActionId },
    #[error("action {action_id} has no immutable retained request")]
    MissingActionRequest { action_id: ActionId },
    #[error("action {action_id} cannot be atomically settled from its current state")]
    ActionCannotSettle { action_id: ActionId },
    #[error("settled action {action_id} refers to missing event {event_seq}")]
    MissingSettledEvent { action_id: ActionId, event_seq: i64 },
    #[error("stored value is invalid: {0}")]
    InvalidStoredValue(&'static str),
    #[error("backup destination already exists: {0}")]
    BackupExists(std::path::PathBuf),
    #[error("backup integrity check failed: {result}")]
    BackupIntegrity { result: String },
    #[error(
        "WAL checkpoint was blocked: log frames {log_frames}, checkpointed {checkpointed_frames}"
    )]
    CheckpointBusy {
        log_frames: i64,
        checkpointed_frames: i64,
    },
    #[error("row count overflowed this platform")]
    CountOverflow,
}

#[cfg(test)]
mod tests {
    use super::{
        ActionPreparation, AppendEvent, AppendOutcome, Ledger, LedgerError, LedgerOptions,
    };
    use local_ai_core::{
        ActionId, CorrelationId, EgressPolicy, EventId, IdempotencyKey, Locality, ProducerIdentity,
        RetrySafety, SchemaVersion, SessionId, Sha256Digest,
    };
    use tempfile::tempdir;

    #[test]
    fn read_only_observer_sees_live_receipts_but_cannot_create_or_change_actions() {
        let dir = tempdir().unwrap();
        let absent = dir.path().join("absent.db");
        assert!(Ledger::open_read_only(&absent).is_err());
        assert!(!absent.exists());
        let path = dir.path().join("ledger.db");
        let mut writer = Ledger::open(&path, 1).unwrap();
        let id = ActionId::new();
        let request = serde_json::json!({"exact":"controller action"});
        let digest = Sha256Digest::hash(serde_json::to_vec(&request).unwrap().as_slice());
        writer.prepare_action_with_request(id, IdempotencyKey::new(), digest,
            RetrySafety::Idempotent, 2, &request).unwrap();
        let mut observer = Ledger::open_read_only(&path).unwrap();
        assert_eq!(observer.action_request(id).unwrap().unwrap().request, request);
        let forbidden = ActionId::new();
        assert!(observer.prepare_action_with_request(forbidden, IdempotencyKey::new(), digest,
            RetrySafety::Idempotent, 3, &request).is_err());
        assert!(writer.action_request(forbidden).unwrap().is_none());
        assert_eq!(writer.action_request(id).unwrap().unwrap().request_sha256, digest);
    }

    #[test]
    fn read_only_observer_rejects_old_schema_without_migrating_it() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ledger.db");
        let writer = Ledger::open(&path, 1).unwrap();
        writer.connection.pragma_update(None, "user_version", 1_i64).unwrap();
        assert!(matches!(Ledger::open_read_only(&path), Err(LedgerError::ReadOnlySchema { current: 1, .. })));
        let version: i64 = writer.connection.pragma_query_value(None, "user_version", |r|r.get(0)).unwrap();
        assert_eq!(version, 1);
    }

    #[test]
    fn configured_event_limit_is_enforced_before_a_transaction() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open_with_options(
            directory.path().join("ledger.db"),
            1,
            LedgerOptions {
                busy_timeout: std::time::Duration::from_millis(10),
                max_event_json_bytes: 64,
            },
        )
        .expect("open ledger");
        let event = fixture(SessionId::new());
        assert!(matches!(
            ledger.append(&event),
            Err(LedgerError::EventTooLarge {
                limit: 64,
                actual: _
            })
        ));
        assert!(ledger.get(1).expect("query ledger").is_none());
    }

    #[test]
    fn configured_busy_timeout_reaches_sqlite() {
        let directory = tempdir().expect("temporary directory");
        let ledger = Ledger::open_with_options(
            directory.path().join("ledger.db"),
            1,
            LedgerOptions {
                busy_timeout: std::time::Duration::from_millis(37),
                max_event_json_bytes: 1_024,
            },
        )
        .expect("open ledger");
        let actual: i64 = ledger
            .connection
            .pragma_query_value(None, "busy_timeout", |row| row.get(0))
            .expect("read busy timeout");
        assert_eq!(actual, 37);
    }

    #[test]
    fn crash_worker_entry() {
        let Some(database_path) = std::env::var_os("LOCAL_AI_CRASH_WORKER_DB") else {
            return;
        };
        let ready_path =
            std::env::var_os("LOCAL_AI_CRASH_WORKER_READY").expect("worker ready path is present");
        let mut ledger = Ledger::open(database_path, 1).expect("worker opens ledger");
        let session_id = SessionId::new();
        for index in 0..1_000_000_i64 {
            let mut event = fixture(session_id);
            event.occurred_at_ms = index;
            ledger.append(&event).expect("worker appends event");
            if index == 0 {
                std::fs::write(&ready_path, b"committed").expect("worker signals first commit");
            }
        }
    }

    fn fixture(session_id: SessionId) -> AppendEvent {
        AppendEvent {
            event_id: EventId::new(),
            session_id,
            correlation_id: CorrelationId::new(),
            event_kind: "action.settled".to_owned(),
            schema: SchemaVersion::V1_0,
            occurred_at_ms: 100,
            producer: ProducerIdentity {
                adapter: "test".to_owned(),
                implementation_version: "1".to_owned(),
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
            },
            payload: serde_json::json!({"result": "passed"}),
            evidence_sha256: Some(Sha256Digest::hash(b"evidence")),
            idempotency_key: IdempotencyKey::new(),
            request_sha256: Sha256Digest::hash(b"request"),
        }
    }

    #[test]
    fn append_replay_and_projection_are_atomic() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        let session_id = SessionId::new();
        let event = fixture(session_id);
        let first = ledger.append(&event).expect("append event");
        let replay = ledger.append(&event).expect("replay event");
        assert!(matches!(first, AppendOutcome::Appended { event_seq: 1 }));
        assert_eq!(replay, AppendOutcome::Replayed { event_seq: 1 });

        let stored = ledger.get(1).expect("read event").expect("event exists");
        assert_eq!(stored.event_id, event.event_id);
        assert_eq!(stored.payload, event.payload);
        let projection = ledger
            .session_projection(session_id)
            .expect("read projection")
            .expect("projection exists");
        assert_eq!(projection.event_count, 1);
        assert_eq!(projection.last_event_seq, 1);
    }

    #[test]
    fn idempotency_key_cannot_change_request() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        let mut event = fixture(SessionId::new());
        ledger.append(&event).expect("append event");
        event.request_sha256 = Sha256Digest::hash(b"different request");
        assert!(matches!(
            ledger.append(&event),
            Err(LedgerError::IdempotencyConflict { .. })
        ));
    }

    #[test]
    fn idempotency_lookup_returns_the_settled_event() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        let event = fixture(SessionId::new());
        ledger.append(&event).expect("append event");
        let stored = ledger
            .idempotency_event(event.idempotency_key, event.request_sha256)
            .expect("lookup idempotency")
            .expect("settled event");
        assert_eq!(stored.event_id, event.event_id);
    }

    #[test]
    fn running_action_requires_explicit_safe_recovery() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("ledger.db");
        let mut ledger = Ledger::open(&path, 1).expect("open ledger");
        let action_id = ActionId::new();
        let key = IdempotencyKey::new();
        let digest = Sha256Digest::hash(b"action request");
        assert_eq!(
            ledger
                .prepare_action(action_id, key, digest, RetrySafety::Idempotent, 10)
                .expect("prepare action"),
            ActionPreparation::Ready
        );
        ledger
            .mark_action_running(action_id, 11)
            .expect("mark running");
        drop(ledger);
        let mut ledger = Ledger::open(&path, 12).expect("reopen interrupted ledger");
        assert_eq!(
            ledger
                .prepare_action(action_id, key, digest, RetrySafety::Idempotent, 13)
                .expect("inspect running action"),
            ActionPreparation::RecoveryRequired {
                retry_safety: RetrySafety::Idempotent,
                attempt_count: 1,
            }
        );
        ledger
            .recover_action(action_id)
            .expect("recover safe action");
        assert_eq!(
            ledger
                .prepare_action(action_id, key, digest, RetrySafety::Idempotent, 14)
                .expect("prepare recovered action"),
            ActionPreparation::Ready
        );
    }

    #[test]
    fn non_idempotent_running_action_requires_reconciliation() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        let action_id = ActionId::new();
        let key = IdempotencyKey::new();
        let digest = Sha256Digest::hash(b"external action");
        ledger
            .prepare_action(
                action_id,
                key,
                digest,
                RetrySafety::RequiresReconciliation,
                10,
            )
            .expect("prepare action");
        ledger
            .mark_action_running(action_id, 11)
            .expect("mark running");
        assert!(matches!(
            ledger.recover_action(action_id),
            Err(LedgerError::ReconciliationRequired { .. })
        ));
    }

    #[test]
    fn reconciliation_request_is_exact_and_only_available_for_running_non_idempotent_work() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        let request = serde_json::json!({"operation": "publish", "revision": 7});
        let request_json = serde_json::to_string(&request).expect("serialize request");

        let prepared_id = ActionId::new();
        ledger
            .prepare_action_with_request(
                prepared_id,
                IdempotencyKey::new(),
                Sha256Digest::hash(request_json.as_bytes()),
                RetrySafety::RequiresReconciliation,
                10,
                &request,
            )
            .expect("prepare reconciliation action");
        assert!(matches!(
            ledger.running_reconciliation_request(prepared_id),
            Err(LedgerError::ActionNotRunning { .. })
        ));

        let retry_safe_id = ActionId::new();
        ledger
            .prepare_action_with_request(
                retry_safe_id,
                IdempotencyKey::new(),
                Sha256Digest::hash(request_json.as_bytes()),
                RetrySafety::Idempotent,
                11,
                &request,
            )
            .expect("prepare retry-safe action");
        ledger
            .mark_action_running(retry_safe_id, 12)
            .expect("mark retry-safe action running");
        assert!(matches!(
            ledger.running_reconciliation_request(retry_safe_id),
            Err(LedgerError::ActionDoesNotRequireReconciliation { .. })
        ));

        let reconcile_id = ActionId::new();
        let digest = Sha256Digest::hash(request_json.as_bytes());
        ledger
            .prepare_action_with_request(
                reconcile_id,
                IdempotencyKey::new(),
                digest,
                RetrySafety::RequiresReconciliation,
                13,
                &request,
            )
            .expect("prepare retained reconciliation action");
        ledger
            .mark_action_running(reconcile_id, 14)
            .expect("mark reconciliation action running");
        let retained = ledger
            .running_reconciliation_request(reconcile_id)
            .expect("read exact reconciliation request");
        assert_eq!(retained.action_id, reconcile_id);
        assert_eq!(retained.request_sha256, digest);
        assert_eq!(retained.request, request);

        assert!(matches!(
            ledger.running_reconciliation_request(ActionId::new()),
            Err(LedgerError::UnknownAction { .. })
        ));
    }

    #[test]
    fn action_settlement_and_event_are_one_transaction() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        let action_id = ActionId::new();
        let mut event = fixture(SessionId::new());
        ledger
            .prepare_action(
                action_id,
                event.idempotency_key,
                event.request_sha256,
                RetrySafety::Idempotent,
                10,
            )
            .expect("prepare action");
        assert!(matches!(
            ledger.settle_action(ActionId::new(), &event),
            Err(LedgerError::ActionCannotSettle { .. })
        ));
        assert!(ledger.get(1).expect("read rolled-back event").is_none());

        ledger
            .mark_action_running(action_id, 11)
            .expect("mark running");
        event.occurred_at_ms = 12;
        assert_eq!(
            ledger
                .settle_action(action_id, &event)
                .expect("settle action"),
            AppendOutcome::Appended { event_seq: 1 }
        );
        assert_eq!(
            ledger
                .prepare_action(
                    action_id,
                    event.idempotency_key,
                    event.request_sha256,
                    RetrySafety::Idempotent,
                    13,
                )
                .expect("replay settled action"),
            ActionPreparation::Settled { event_seq: 1 }
        );
    }

    #[test]
    fn structured_action_request_is_retained_and_verified() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        let action_id = ActionId::new();
        let key = IdempotencyKey::new();
        let request = serde_json::json!({
            "action_id": action_id,
            "action_kind": "process.run",
            "input": {"arguments": ["test", "--all-targets"], "program": "cargo"},
        });
        let request_json = serde_json::to_string(&request).expect("serialize request");
        let digest = Sha256Digest::hash(request_json.as_bytes());
        assert_eq!(
            ledger
                .prepare_action_with_request(
                    action_id,
                    key,
                    digest,
                    RetrySafety::Idempotent,
                    10,
                    &request,
                )
                .expect("prepare retained request"),
            ActionPreparation::Ready
        );
        let retained = ledger
            .action_request(action_id)
            .expect("read request")
            .expect("request exists");
        assert_eq!(retained.request_sha256, digest);
        assert_eq!(retained.request, request);
        assert!(
            ledger
                .settled_action_event(action_id)
                .expect("query action")
                .is_none()
        );
        assert!(matches!(
            ledger.prepare_action_with_request(
                action_id,
                key,
                digest,
                RetrySafety::Idempotent,
                11,
                &serde_json::json!({"different": true}),
            ),
            Err(LedgerError::ActionRequestDigestMismatch)
        ));
        assert!(
            ledger
                .execute_for_test("UPDATE action_requests SET request_json = '{}'")
                .is_err()
        );
        assert!(
            ledger
                .execute_for_test("DELETE FROM action_requests")
                .is_err()
        );
    }

    #[test]
    fn version_one_database_migrates_to_retained_action_requests() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("ledger.db");
        let connection = rusqlite::Connection::open(&path).expect("open v1 fixture");
        connection
            .pragma_update(None, "application_id", super::APPLICATION_ID)
            .expect("set application identity");
        connection
            .execute_batch(super::MIGRATION_1)
            .expect("install v1 schema");
        connection
            .execute(
                "INSERT INTO schema_migrations(version, name, applied_at_ms)
                 VALUES (1, 'initial-ledger', 1)",
                [],
            )
            .expect("record v1 migration");
        connection
            .pragma_update(None, "user_version", 1_i64)
            .expect("mark v1 schema");
        drop(connection);

        let mut ledger = Ledger::open(&path, 20).expect("migrate v1 ledger");
        let action_id = ActionId::new();
        let request = serde_json::json!({"action_id": action_id});
        let digest = Sha256Digest::hash(
            serde_json::to_string(&request)
                .expect("serialize request")
                .as_bytes(),
        );
        ledger
            .prepare_action_with_request(
                action_id,
                IdempotencyKey::new(),
                digest,
                RetrySafety::Idempotent,
                21,
                &request,
            )
            .expect("prepare request after migration");
        assert!(
            ledger
                .action_request(action_id)
                .expect("read migrated table")
                .is_some()
        );
    }

    #[test]
    fn event_rows_reject_update_and_delete() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        ledger
            .append(&fixture(SessionId::new()))
            .expect("append event");
        assert!(
            ledger
                .execute_for_test("UPDATE events SET event_kind = 'changed'")
                .is_err()
        );
        assert!(ledger.execute_for_test("DELETE FROM events").is_err());
    }

    #[test]
    fn online_backup_reopens_with_integrity() {
        let directory = tempdir().expect("temporary directory");
        let mut ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        ledger
            .append(&fixture(SessionId::new()))
            .expect("append event");
        let backup = directory.path().join("backup.db");
        ledger.backup_to(&backup).expect("create and verify backup");
        let restored = Ledger::open(&backup, 2).expect("open restored backup");
        let report = restored.integrity_check().expect("integrity check");
        assert_eq!(report.result, "ok");
        assert_eq!(report.foreign_key_violations, 0);
        assert!(restored.get(1).expect("read restored event").is_some());
    }

    #[test]
    fn migration_identity_and_future_schema_are_guarded() {
        let directory = tempdir().expect("temporary directory");
        let foreign_path = directory.path().join("foreign.db");
        let foreign = rusqlite::Connection::open(&foreign_path).expect("open foreign database");
        foreign
            .pragma_update(None, "application_id", 123_i64)
            .expect("set foreign application id");
        drop(foreign);
        assert!(matches!(
            Ledger::open(&foreign_path, 1),
            Err(LedgerError::WrongApplicationId {
                application_id: 123
            })
        ));

        let future_path = directory.path().join("future.db");
        drop(Ledger::open(&future_path, 10).expect("create current database"));
        let future = rusqlite::Connection::open(&future_path).expect("open future fixture");
        future
            .pragma_update(None, "user_version", 999_i64)
            .expect("set future version");
        drop(future);
        assert!(matches!(
            Ledger::open(&future_path, 11),
            Err(LedgerError::NewerSchema { current: 999 })
        ));
    }

    #[test]
    fn long_reader_is_reported_instead_of_false_checkpoint_success() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("ledger.db");
        let mut ledger = Ledger::open(&path, 1).expect("open ledger");
        let session_id = SessionId::new();
        ledger.append(&fixture(session_id)).expect("initial event");

        let reader = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .expect("open reader");
        reader.execute_batch("BEGIN").expect("begin reader");
        let _: i64 = reader
            .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
            .expect("pin read snapshot");

        for index in 0..100 {
            let mut event = fixture(session_id);
            event.occurred_at_ms = index;
            ledger.append(&event).expect("append under reader");
        }
        assert!(matches!(
            ledger.checkpoint_truncate(),
            Err(LedgerError::CheckpointBusy { .. })
        ));
        reader.execute_batch("COMMIT").expect("release reader");
        assert!(ledger.checkpoint_truncate().is_ok());
    }

    #[test]
    fn concurrent_readers_observe_monotonic_counts_during_writes() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;

        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("ledger.db");
        let mut ledger = Ledger::open(&path, 1).expect("open ledger");
        let stop = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let path = path.clone();
                let stop = Arc::clone(&stop);
                thread::spawn(move || {
                    let reader = rusqlite::Connection::open_with_flags(
                        path,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                    )
                    .expect("open concurrent reader");
                    let mut previous = 0_i64;
                    while !stop.load(Ordering::Acquire) {
                        let count: i64 = reader
                            .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
                            .expect("read concurrent count");
                        assert!(count >= previous);
                        previous = count;
                        thread::yield_now();
                    }
                    previous
                })
            })
            .collect();

        let session_id = SessionId::new();
        for index in 0..1_000 {
            let mut event = fixture(session_id);
            event.occurred_at_ms = index;
            ledger.append(&event).expect("append with readers");
        }
        stop.store(true, Ordering::Release);
        for reader in readers {
            let observed = reader.join().expect("join reader");
            assert!((0..=1_000).contains(&observed));
        }
        let report = ledger.integrity_check().expect("integrity after readers");
        assert_eq!(report.result, "ok");
        assert_eq!(report.foreign_key_violations, 0);
    }

    #[cfg(unix)]
    #[test]
    fn repeated_kill_and_reopen_preserves_atomic_projection() {
        use std::process::{Command, Stdio};
        use std::thread;
        use std::time::Duration;

        let iterations = std::env::var("LOCAL_AI_CRASH_ITERATIONS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(8);
        let test_binary = std::env::current_exe().expect("locate test binary");

        for iteration in 0..iterations {
            let directory = tempdir().expect("temporary crash directory");
            let database_path = directory.path().join("ledger.db");
            let ready_path = directory.path().join("ready");
            let mut child = Command::new(&test_binary)
                .args([
                    "--exact",
                    "ledger::tests::crash_worker_entry",
                    "--nocapture",
                ])
                .env("LOCAL_AI_CRASH_WORKER_DB", &database_path)
                .env("LOCAL_AI_CRASH_WORKER_READY", &ready_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn crash worker");

            let mut ready = false;
            for _ in 0..400 {
                if ready_path.is_file() {
                    ready = true;
                    break;
                }
                assert!(child.try_wait().expect("poll worker").is_none());
                thread::sleep(Duration::from_millis(2));
            }
            assert!(ready, "worker never committed its first event");
            let jitter_ms = u64::try_from(iteration % 7).expect("small jitter") + 1;
            thread::sleep(Duration::from_millis(jitter_ms));
            child.kill().expect("kill worker");
            let _status = child.wait().expect("reap worker");

            let ledger = Ledger::open(&database_path, 2).expect("reopen killed ledger");
            let report = ledger.integrity_check().expect("integrity after kill");
            assert_eq!(report.result, "ok");
            assert_eq!(report.foreign_key_violations, 0);
            let event_count: i64 = ledger
                .connection
                .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
                .expect("count events");
            let projection: (i64, i64) = ledger
                .connection
                .query_row(
                    "SELECT sum(event_count), max(last_event_seq) FROM session_projection",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .expect("read projection totals");
            assert!(event_count >= 1);
            assert_eq!(projection, (event_count, event_count));
        }
    }
}
