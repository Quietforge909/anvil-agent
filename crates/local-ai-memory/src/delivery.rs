use crate::{MemoryStore, MemoryStoreError};
use local_ai_core::{EventId, OwnerId, Sha256Digest, TaskId};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

const RECORD_VERSION: u16 = 1;
const MAX_RECORD_BYTES: usize = 64 * 1024;

/// Owner-selected presentation behavior for model turns. This is deliberately
/// separate from capability, permission, model, reasoning, and goal state.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelDeliveryProfile {
    #[default]
    Interactive,
    FocusedExecution,
}

/// Compact immutable binding copied into every compiled model context.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryProfileBinding {
    pub profile: ModelDeliveryProfile,
    pub revision: u64,
    pub head_sha256: Sha256Digest,
}

impl DeliveryProfileBinding {
    #[must_use]
    pub fn is_legacy_unbound(self) -> bool {
        self.revision == 0 && self.head_sha256.as_bytes() == &[0; 32]
    }
}

impl Default for DeliveryProfileBinding {
    fn default() -> Self {
        Self {
            profile: ModelDeliveryProfile::Interactive,
            revision: 0,
            head_sha256: zero_digest(),
        }
    }
}

/// The restart-safe current delivery mode for one durable task.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryProfileHead {
    pub version: u16,
    pub task_id: TaskId,
    pub owner_id: OwnerId,
    pub revision: u64,
    pub profile: ModelDeliveryProfile,
    pub last_event_id: EventId,
    pub updated_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

impl DeliveryProfileHead {
    #[must_use]
    pub const fn binding(&self) -> DeliveryProfileBinding {
        DeliveryProfileBinding {
            profile: self.profile,
            revision: self.revision,
            head_sha256: self.integrity_sha256,
        }
    }
}

/// Compare-and-swap request for an explicit owner profile change.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryProfileSelection {
    pub event_id: EventId,
    pub task_id: TaskId,
    pub owner_id: OwnerId,
    pub expected_revision: u64,
    pub expected_head_sha256: Sha256Digest,
    pub profile: ModelDeliveryProfile,
    pub selected_at_ms: i64,
}

/// Append-only reasoned fact from which the profile head can be reconstructed.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryProfileEvent {
    pub version: u16,
    pub event_id: EventId,
    pub task_id: TaskId,
    pub owner_id: OwnerId,
    pub revision: u64,
    pub prior_head_sha256: Option<Sha256Digest>,
    pub profile: ModelDeliveryProfile,
    pub selected_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryProfileSelectionReceipt {
    pub event: DeliveryProfileEvent,
    /// The exact head produced by `event`; stable even if a later selection is
    /// active when this idempotency key is replayed.
    pub selected_head: DeliveryProfileHead,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeliveryProfileIntegrityCounts {
    pub events: usize,
    pub heads: usize,
}

impl MemoryStore {
    /// Load and verify the current persisted delivery profile for a task.
    pub fn delivery_profile(
        &self,
        task_id: TaskId,
    ) -> Result<DeliveryProfileHead, MemoryStoreError> {
        if !task_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("delivery profile task ID"));
        }
        load_head(&self.connection, task_id)
    }

    /// Atomically append an owner-selected mode and advance the task head.
    pub fn select_delivery_profile(
        &mut self,
        request: &DeliveryProfileSelection,
    ) -> Result<DeliveryProfileSelectionReceipt, MemoryStoreError> {
        validate_selection(request)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(event) = load_event_optional(&transaction, request.event_id)? {
            let active_head = load_head(&transaction, request.task_id)?;
            let selected_head = head_from_event(&event)?;
            if !selection_matches_event(request, &event)
                || active_head.revision < event.revision
                || active_head.task_id != event.task_id
                || active_head.owner_id != event.owner_id
                || active_head.revision == event.revision && active_head != selected_head
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(DeliveryProfileSelectionReceipt {
                event,
                selected_head,
            });
        }

        let head = load_head(&transaction, request.task_id)?;
        if head.owner_id != request.owner_id {
            return Err(MemoryStoreError::InvalidInput(
                "delivery profile owner scope",
            ));
        }
        if request.expected_revision != head.revision
            || request.expected_head_sha256 != head.integrity_sha256
            || request.profile == head.profile
            || request.selected_at_ms < head.updated_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let revision = head
            .revision
            .checked_add(1)
            .ok_or(MemoryStoreError::InvalidInput("delivery profile revision"))?;
        let event = event_record(
            request.event_id,
            request.task_id,
            request.owner_id,
            revision,
            Some(head.integrity_sha256),
            request.profile,
            request.selected_at_ms,
        )?;
        let next = head_from_event(&event)?;
        insert_event(&transaction, &event)?;
        replace_head(&transaction, &head, &next)?;
        transaction.commit()?;
        Ok(DeliveryProfileSelectionReceipt {
            event,
            selected_head: next,
        })
    }
}

/// Initialize the default explicitly and atomically with a newly accepted goal.
pub(crate) fn insert_initial_delivery_profile(
    transaction: &Transaction<'_>,
    task_id: TaskId,
    owner_id: OwnerId,
    selected_at_ms: i64,
) -> Result<DeliveryProfileHead, MemoryStoreError> {
    let event = event_record(
        EventId::from_uuid(task_id.as_uuid()),
        task_id,
        owner_id,
        1,
        None,
        ModelDeliveryProfile::Interactive,
        selected_at_ms,
    )?;
    let head = head_from_event(&event)?;
    insert_event(transaction, &event)?;
    insert_head(transaction, &head)?;
    Ok(head)
}

/// Backfill pre-v24 active goals with the same deterministic initial profile
/// that a fresh v24 goal receives.
pub(crate) fn backfill_delivery_profiles(
    transaction: &Transaction<'_>,
) -> Result<(), MemoryStoreError> {
    let mut statement = transaction.prepare(
        "SELECT a.task_id, g.owner_id, g.created_at_ms
         FROM active_goal_heads a
         JOIN durable_goals g ON g.goal_id = a.goal_id
         LEFT JOIN delivery_profile_heads h ON h.task_id = a.task_id
         WHERE h.task_id IS NULL ORDER BY a.task_id",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    for (task_id, owner_id, created_at_ms) in rows {
        insert_initial_delivery_profile(
            transaction,
            parse_task_id(&task_id)?,
            parse_owner_id(&owner_id)?,
            created_at_ms,
        )?;
    }
    Ok(())
}

pub(crate) fn verify_delivery_profile_head(
    head: &DeliveryProfileHead,
) -> Result<(), MemoryStoreError> {
    if head.version != RECORD_VERSION
        || !head.task_id.is_v7()
        || !head.owner_id.is_v7()
        || !head.last_event_id.is_v7()
        || head.revision == 0
        || head.updated_at_ms < 0
        || digest_record(head)? != head.integrity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

pub(crate) fn audit_delivery_profiles(
    connection: &Connection,
) -> Result<DeliveryProfileIntegrityCounts, MemoryStoreError> {
    let mut expected_heads = BTreeMap::<TaskId, DeliveryProfileHead>::new();
    let mut event_count = 0_usize;
    let mut statement = connection.prepare(
        "SELECT event_id, task_id, owner_id, revision, prior_head_sha256,
                profile, selected_at_ms, record_json, integrity_sha256
         FROM delivery_profile_events ORDER BY task_id, revision",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let event_id = parse_event_id(&row.get::<_, String>(0)?)?;
        let task_id = parse_task_id(&row.get::<_, String>(1)?)?;
        let owner_id = parse_owner_id(&row.get::<_, String>(2)?)?;
        let revision = decode_revision(row.get::<_, i64>(3)?)?;
        let prior_head_sha256 = row
            .get::<_, Option<Vec<u8>>>(4)?
            .as_deref()
            .map(decode_digest)
            .transpose()?;
        let profile = decode_profile(&row.get::<_, String>(5)?)?;
        let selected_at_ms = row.get::<_, i64>(6)?;
        let event: DeliveryProfileEvent =
            decode_record(&row.get::<_, String>(7)?, &row.get::<_, Vec<u8>>(8)?)?;
        if event.event_id != event_id
            || event.task_id != task_id
            || event.owner_id != owner_id
            || event.revision != revision
            || event.prior_head_sha256 != prior_head_sha256
            || event.profile != profile
            || event.selected_at_ms != selected_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_event(&event)?;
        let prior = expected_heads.get(&task_id);
        if event.revision == 1 {
            if prior.is_some()
                || event.prior_head_sha256.is_some()
                || event.profile != ModelDeliveryProfile::Interactive
                || event.event_id != EventId::from_uuid(task_id.as_uuid())
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        } else if prior.is_none_or(|head| {
            event.revision != head.revision + 1
                || event.owner_id != head.owner_id
                || event.prior_head_sha256 != Some(head.integrity_sha256)
                || event.profile == head.profile
                || event.selected_at_ms < head.updated_at_ms
        }) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        expected_heads.insert(task_id, head_from_event(&event)?);
        event_count += 1;
    }
    drop(rows);
    drop(statement);

    let mut head_count = 0_usize;
    let mut statement = connection.prepare(
        "SELECT task_id, owner_id, revision, profile, last_event_id,
                updated_at_ms, record_json, integrity_sha256
         FROM delivery_profile_heads ORDER BY task_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let task_id = parse_task_id(&row.get::<_, String>(0)?)?;
        let head = decode_head_row(row)?;
        let expected = expected_heads
            .remove(&task_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if head != expected {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let active_owner: String = connection.query_row(
            "SELECT g.owner_id FROM active_goal_heads a
             JOIN durable_goals g ON g.goal_id = a.goal_id WHERE a.task_id = ?1",
            [task_id.to_string()],
            |inner| inner.get(0),
        )?;
        if parse_owner_id(&active_owner)? != head.owner_id {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        head_count += 1;
    }
    if !expected_heads.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let active_goals: i64 =
        connection.query_row("SELECT count(*) FROM active_goal_heads", [], |row| {
            row.get(0)
        })?;
    if usize::try_from(active_goals)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("delivery profile head count"))?
        != head_count
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(DeliveryProfileIntegrityCounts {
        events: event_count,
        heads: head_count,
    })
}

fn validate_selection(request: &DeliveryProfileSelection) -> Result<(), MemoryStoreError> {
    if !request.event_id.is_v7()
        || !request.task_id.is_v7()
        || !request.owner_id.is_v7()
        || request.expected_revision == 0
        || request.expected_head_sha256 == zero_digest()
        || request.selected_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("delivery profile selection"));
    }
    Ok(())
}

fn validate_event(event: &DeliveryProfileEvent) -> Result<(), MemoryStoreError> {
    if event.version != RECORD_VERSION
        || !event.event_id.is_v7()
        || !event.task_id.is_v7()
        || !event.owner_id.is_v7()
        || event.revision == 0
        || event.selected_at_ms < 0
        || (event.revision == 1) != event.prior_head_sha256.is_none()
        || digest_record(event)? != event.integrity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn event_record(
    event_id: EventId,
    task_id: TaskId,
    owner_id: OwnerId,
    revision: u64,
    prior_head_sha256: Option<Sha256Digest>,
    profile: ModelDeliveryProfile,
    selected_at_ms: i64,
) -> Result<DeliveryProfileEvent, MemoryStoreError> {
    let mut event = DeliveryProfileEvent {
        version: RECORD_VERSION,
        event_id,
        task_id,
        owner_id,
        revision,
        prior_head_sha256,
        profile,
        selected_at_ms,
        integrity_sha256: zero_digest(),
    };
    event.integrity_sha256 = digest_record(&event)?;
    validate_event(&event)?;
    Ok(event)
}

fn head_from_event(event: &DeliveryProfileEvent) -> Result<DeliveryProfileHead, MemoryStoreError> {
    let mut head = DeliveryProfileHead {
        version: RECORD_VERSION,
        task_id: event.task_id,
        owner_id: event.owner_id,
        revision: event.revision,
        profile: event.profile,
        last_event_id: event.event_id,
        updated_at_ms: event.selected_at_ms,
        integrity_sha256: zero_digest(),
    };
    head.integrity_sha256 = digest_record(&head)?;
    verify_delivery_profile_head(&head)?;
    Ok(head)
}

fn selection_matches_event(
    request: &DeliveryProfileSelection,
    event: &DeliveryProfileEvent,
) -> bool {
    event.event_id == request.event_id
        && event.task_id == request.task_id
        && event.owner_id == request.owner_id
        && event.revision == request.expected_revision + 1
        && event.prior_head_sha256 == Some(request.expected_head_sha256)
        && event.profile == request.profile
        && event.selected_at_ms == request.selected_at_ms
}

fn insert_event(
    connection: &Connection,
    event: &DeliveryProfileEvent,
) -> Result<(), MemoryStoreError> {
    connection.execute(
        "INSERT INTO delivery_profile_events(
            event_id, task_id, owner_id, revision, prior_head_sha256,
            profile, selected_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            event.event_id.to_string(),
            event.task_id.to_string(),
            event.owner_id.to_string(),
            encode_revision(event.revision)?,
            event
                .prior_head_sha256
                .map(|value| value.as_bytes().to_vec()),
            encode_profile(event.profile),
            event.selected_at_ms,
            checked_json(event)?,
            event.integrity_sha256.as_bytes().to_vec(),
        ],
    )?;
    Ok(())
}

fn insert_head(
    connection: &Connection,
    head: &DeliveryProfileHead,
) -> Result<(), MemoryStoreError> {
    connection.execute(
        "INSERT INTO delivery_profile_heads(
            task_id, owner_id, revision, profile, last_event_id,
            updated_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            head.task_id.to_string(),
            head.owner_id.to_string(),
            encode_revision(head.revision)?,
            encode_profile(head.profile),
            head.last_event_id.to_string(),
            head.updated_at_ms,
            checked_json(head)?,
            head.integrity_sha256.as_bytes().to_vec(),
        ],
    )?;
    Ok(())
}

fn replace_head(
    connection: &Connection,
    prior: &DeliveryProfileHead,
    head: &DeliveryProfileHead,
) -> Result<(), MemoryStoreError> {
    let changed = connection.execute(
        "UPDATE delivery_profile_heads SET
            owner_id = ?1, revision = ?2, profile = ?3, last_event_id = ?4,
            updated_at_ms = ?5, record_json = ?6, integrity_sha256 = ?7
         WHERE task_id = ?8 AND revision = ?9 AND integrity_sha256 = ?10",
        params![
            head.owner_id.to_string(),
            encode_revision(head.revision)?,
            encode_profile(head.profile),
            head.last_event_id.to_string(),
            head.updated_at_ms,
            checked_json(head)?,
            head.integrity_sha256.as_bytes().to_vec(),
            prior.task_id.to_string(),
            encode_revision(prior.revision)?,
            prior.integrity_sha256.as_bytes().to_vec(),
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn load_event_optional(
    connection: &Connection,
    event_id: EventId,
) -> Result<Option<DeliveryProfileEvent>, MemoryStoreError> {
    connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM delivery_profile_events
             WHERE event_id = ?1",
            [event_id.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
        .map(|(json, digest)| decode_record(&json, &digest))
        .transpose()
}

fn load_head(
    connection: &Connection,
    task_id: TaskId,
) -> Result<DeliveryProfileHead, MemoryStoreError> {
    connection
        .query_row(
            "SELECT task_id, owner_id, revision, profile, last_event_id,
                    updated_at_ms, record_json, integrity_sha256
             FROM delivery_profile_heads WHERE task_id = ?1",
            [task_id.to_string()],
            decode_head_row,
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)
}

fn decode_head_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeliveryProfileHead> {
    let task_id = row.get::<_, String>(0)?;
    let owner_id = row.get::<_, String>(1)?;
    let revision = row.get::<_, i64>(2)?;
    let profile = row.get::<_, String>(3)?;
    let last_event_id = row.get::<_, String>(4)?;
    let updated_at_ms = row.get::<_, i64>(5)?;
    let json = row.get::<_, String>(6)?;
    let digest = row.get::<_, Vec<u8>>(7)?;
    decode_head_components(
        &task_id,
        &owner_id,
        revision,
        &profile,
        &last_event_id,
        updated_at_ms,
        &json,
        &digest,
    )
    .map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(error))
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_head_components(
    task_id: &str,
    owner_id: &str,
    revision: i64,
    profile: &str,
    last_event_id: &str,
    updated_at_ms: i64,
    json: &str,
    digest: &[u8],
) -> Result<DeliveryProfileHead, MemoryStoreError> {
    let head: DeliveryProfileHead = decode_record(json, digest)?;
    if head.task_id != parse_task_id(task_id)?
        || head.owner_id != parse_owner_id(owner_id)?
        || head.revision != decode_revision(revision)?
        || head.profile != decode_profile(profile)?
        || head.last_event_id != parse_event_id(last_event_id)?
        || head.updated_at_ms != updated_at_ms
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_delivery_profile_head(&head)?;
    Ok(head)
}

trait IntegrityField {
    fn clear_integrity(&mut self);
    fn integrity(&self) -> Sha256Digest;
}

macro_rules! integrity_field {
    ($($type:ty),+ $(,)?) => {$ (
        impl IntegrityField for $type {
            fn clear_integrity(&mut self) {
                self.integrity_sha256 = zero_digest();
            }

            fn integrity(&self) -> Sha256Digest {
                self.integrity_sha256
            }
        }
    )+};
}

integrity_field!(DeliveryProfileEvent, DeliveryProfileHead);

fn digest_record<T>(record: &T) -> Result<Sha256Digest, MemoryStoreError>
where
    T: Clone + Serialize + IntegrityField,
{
    let mut canonical = record.clone();
    canonical.clear_integrity();
    Ok(Sha256Digest::hash(checked_json(&canonical)?.as_bytes()))
}

fn decode_record<T>(json: &str, digest: &[u8]) -> Result<T, MemoryStoreError>
where
    T: Clone + for<'de> Deserialize<'de> + Serialize + IntegrityField,
{
    let record: T = serde_json::from_str(json)?;
    let stored = decode_digest(digest)?;
    if record.integrity() != stored || digest_record(&record)? != stored {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn checked_json(value: &impl Serialize) -> Result<String, MemoryStoreError> {
    let json = serde_json::to_string(value)?;
    if json.len() > MAX_RECORD_BYTES {
        return Err(MemoryStoreError::InvalidInput(
            "delivery profile record size",
        ));
    }
    Ok(json)
}

fn decode_digest(bytes: &[u8]) -> Result<Sha256Digest, MemoryStoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| MemoryStoreError::InvalidStoredValue("delivery profile SHA-256"))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

fn parse_task_id(value: &str) -> Result<TaskId, MemoryStoreError> {
    let id = TaskId::from_uuid(
        Uuid::parse_str(value)
            .map_err(|_| MemoryStoreError::InvalidStoredValue("delivery profile task ID"))?,
    );
    if !id.is_v7() {
        return Err(MemoryStoreError::InvalidStoredValue(
            "delivery profile task ID",
        ));
    }
    Ok(id)
}

fn parse_owner_id(value: &str) -> Result<OwnerId, MemoryStoreError> {
    let id = OwnerId::from_uuid(
        Uuid::parse_str(value)
            .map_err(|_| MemoryStoreError::InvalidStoredValue("delivery profile owner ID"))?,
    );
    if !id.is_v7() {
        return Err(MemoryStoreError::InvalidStoredValue(
            "delivery profile owner ID",
        ));
    }
    Ok(id)
}

fn parse_event_id(value: &str) -> Result<EventId, MemoryStoreError> {
    let id = EventId::from_uuid(
        Uuid::parse_str(value)
            .map_err(|_| MemoryStoreError::InvalidStoredValue("delivery profile event ID"))?,
    );
    if !id.is_v7() {
        return Err(MemoryStoreError::InvalidStoredValue(
            "delivery profile event ID",
        ));
    }
    Ok(id)
}

fn encode_revision(value: u64) -> Result<i64, MemoryStoreError> {
    i64::try_from(value).map_err(|_| MemoryStoreError::InvalidInput("delivery profile revision"))
}

fn decode_revision(value: i64) -> Result<u64, MemoryStoreError> {
    let value = u64::try_from(value)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("delivery profile revision"))?;
    if value == 0 {
        return Err(MemoryStoreError::InvalidStoredValue(
            "delivery profile revision",
        ));
    }
    Ok(value)
}

const fn encode_profile(value: ModelDeliveryProfile) -> &'static str {
    match value {
        ModelDeliveryProfile::Interactive => "interactive",
        ModelDeliveryProfile::FocusedExecution => "focused_execution",
    }
}

fn decode_profile(value: &str) -> Result<ModelDeliveryProfile, MemoryStoreError> {
    match value {
        "interactive" => Ok(ModelDeliveryProfile::Interactive),
        "focused_execution" => Ok(ModelDeliveryProfile::FocusedExecution),
        _ => Err(MemoryStoreError::InvalidStoredValue("delivery profile")),
    }
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}
