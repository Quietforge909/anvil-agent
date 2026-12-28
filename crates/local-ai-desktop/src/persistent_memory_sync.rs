//! Opt-in paired desktop synchronization over the existing revisioned library.
//! No transport, models, pairing UI or automatic conflict winner lives here.
use super::{Entry, Kind, Store, TEXT_BYTES};
#[path = "persistent_memory_sync_protocol.rs"]
pub mod protocol;
use local_ai_core::{OwnerId, Sha256Digest};
pub use protocol::{DesktopPairGrant, Envelope, ObjectOrigin, Operation};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Debug, thiserror::Error)]
pub enum ReconciliationError {
    #[error(
        "Synchronization parent {0} is not retained; send its verified history before retrying"
    )]
    MissingParent(Sha256Digest),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionDesktopLibrary {
    pub owner_id: OwnerId,
    pub domain_id: Uuid,
    pub execution_desktop_id: Uuid,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Cursor {
    pub pair_revision: u64,
    pub after_sequence: i64,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApplyReceipt {
    pub envelope_id: Uuid,
    pub envelope_sha256: Sha256Digest,
    pub inserted_operations: usize,
    pub existing_operations: usize,
    pub conflicted_objects: Vec<Uuid>,
}
pub struct LibrarySync<'a> {
    store: &'a Store,
    authority: ExecutionDesktopLibrary,
}

impl<'a> LibrarySync<'a> {
    /// Explicit local owner enrollment only. Opening normal memory never opts
    /// into sync, pairs a device, starts networking or creates a secret.
    pub fn open(store: &'a Store, authority: ExecutionDesktopLibrary) -> Result<Self> {
        if !authority.owner_id.is_v7()
            || authority.domain_id.is_nil()
            || authority.execution_desktop_id.is_nil()
        {
            return Err("Invalid execution desktop owner/domain identity".into());
        }
        let tx = Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS sync_binding(id INTEGER PRIMARY KEY CHECK(id=1),authority TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS sync_pairs(id TEXT PRIMARY KEY,revision INTEGER NOT NULL,grant_json TEXT NOT NULL,credential BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS sync_objects(object_id TEXT PRIMARY KEY,local_id TEXT NOT NULL UNIQUE,origin TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS sync_operations(sequence INTEGER PRIMARY KEY AUTOINCREMENT,sha TEXT NOT NULL UNIQUE,operation_id TEXT NOT NULL UNIQUE,object_id TEXT NOT NULL,record TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS sync_heads(object_id TEXT NOT NULL,sha TEXT NOT NULL,PRIMARY KEY(object_id,sha));
          CREATE TABLE IF NOT EXISTS sync_observed(local_id TEXT NOT NULL,revision INTEGER NOT NULL,record_sha TEXT NOT NULL,operation_sha TEXT NOT NULL,PRIMARY KEY(local_id,revision));
          CREATE TABLE IF NOT EXISTS sync_inbox(id TEXT PRIMARY KEY,sha TEXT NOT NULL,receipt TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS sync_outbox(id TEXT PRIMARY KEY,request_sha TEXT NOT NULL,packet BLOB NOT NULL,packet_sha TEXT NOT NULL,next_cursor TEXT NOT NULL);")?;
        let binding = serde_json::to_string(&authority)?;
        let old: Option<String> = tx
            .query_row("SELECT authority FROM sync_binding WHERE id=1", [], |r| {
                r.get(0)
            })
            .optional()?;
        if old.as_ref().is_some_and(|old| old != &binding) {
            return Err("Existing library sync owner/desktop identity cannot be retargeted".into());
        }
        tx.execute("INSERT OR IGNORE INTO sync_binding VALUES(1,?1)", [binding])?;
        tx.commit()?;
        Ok(Self { store, authority })
    }

    /// Called only by the authenticated local-owner pairing flow. Never expose
    /// this method as a model-facing tool or accept a connector as a desktop.
    pub fn install_owner_pair(&self, grant: DesktopPairGrant, credential: &[u8; 32]) -> Result<()> {
        grant.validate()?;
        if grant.owner_id != self.authority.owner_id
            || grant.domain_id != self.authority.domain_id
            || grant.local_execution_desktop_id != self.authority.execution_desktop_id
        {
            return Err("Pair grant does not belong to this owner desktop".into());
        }
        let tx = self.transaction()?;
        let old: Option<(i64, String, Vec<u8>)> = tx
            .query_row(
                "SELECT revision,grant_json,credential FROM sync_pairs WHERE id=?1",
                [grant.pair_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let raw = serde_json::to_string(&grant)?;
        if let Some((revision, previous, key)) = old {
            if revision < 1 || grant.revision < revision as u64 {
                return Err("Pair grant revision is stale".into());
            }
            if grant.revision == revision as u64 {
                if previous != raw || key.as_slice() != credential.as_slice() {
                    return Err("Pair revision identity differs".into());
                }
                tx.commit()?;
                return Ok(());
            }
        }
        let revision = i64::try_from(grant.revision)?;
        tx.execute("INSERT INTO sync_pairs VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,grant_json=excluded.grant_json,credential=excluded.credential",params![grant.pair_id.to_string(),revision,raw,credential.as_slice()])?;
        tx.commit()?;
        Ok(())
    }

    pub fn capture_local(&self) -> Result<usize> {
        let tx = self.transaction()?;
        let n = self.capture(&tx)?;
        tx.commit()?;
        Ok(n)
    }

    pub fn export(
        &self,
        pair_id: Uuid,
        envelope_id: Uuid,
        cursor: Cursor,
        limit: usize,
    ) -> Result<(Envelope, Cursor)> {
        if limit == 0 || limit > protocol::MAX_OPERATIONS || cursor.after_sequence < 0 {
            return Err("Invalid bounded synchronization page".into());
        }
        let tx = self.transaction()?;
        let (grant, key) = self.pair(&tx, pair_id)?;
        if !grant.active || cursor.pair_revision != grant.revision {
            return Err("Current owner pair revision requires a fresh cursor".into());
        }
        let request_sha = Sha256Digest::hash(&serde_json::to_vec(&(pair_id, &cursor, limit))?);
        let retained: Option<(String, Vec<u8>, String, String)> = tx
            .query_row(
                "SELECT request_sha,packet,packet_sha,next_cursor FROM sync_outbox WHERE id=?1",
                [envelope_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        if let Some((expected, raw, sha, next)) = retained {
            if expected != request_sha.to_string() || Sha256Digest::hash(&raw).to_string() != sha {
                return Err("Retained synchronization export identity differs".into());
            }
            let envelope = Envelope::decode(&raw)?;
            if envelope.body.envelope_id != envelope_id {
                return Err("Retained export envelope identity differs".into());
            }
            envelope.verify_outgoing(&grant, &key)?;
            let next = serde_json::from_str(&next)?;
            tx.commit()?;
            return Ok((envelope, next));
        }
        self.capture(&tx)?;
        let rows = rows(
            &tx,
            "SELECT sequence,sha FROM sync_operations WHERE sequence>?1 ORDER BY sequence LIMIT 128",
            cursor.after_sequence,
        )?;
        let mut operations = Vec::new();
        let mut after = cursor.after_sequence;
        let mut body_bytes = 0;
        for (sequence, sha) in rows {
            let operation = load(&tx, &sha)?;
            if grant.permits(&operation.record) {
                let bytes = serde_json::to_vec(&operation)?.len();
                if body_bytes + bytes > protocol::MAX_ENVELOPE_BYTES - 4096 {
                    break;
                }
                body_bytes += bytes;
                operations.push(operation);
            }
            after = sequence;
            if operations.len() == limit {
                break;
            }
        }
        let body = protocol::EnvelopeBody {
            version: 1,
            envelope_id,
            owner_id: self.authority.owner_id,
            domain_id: self.authority.domain_id,
            pair_id,
            pair_revision: grant.revision,
            from_execution_desktop_id: self.authority.execution_desktop_id,
            to_execution_desktop_id: grant.peer_execution_desktop_id,
            operations,
        };
        let envelope = Envelope::sign(body, &grant, &key)?;
        let next = Cursor {
            pair_revision: grant.revision,
            after_sequence: after,
        };
        let raw = envelope.encode()?;
        tx.execute(
            "INSERT INTO sync_outbox VALUES(?1,?2,?3,?4,?5)",
            params![
                envelope_id.to_string(),
                request_sha.to_string(),
                raw,
                Sha256Digest::hash(&raw).to_string(),
                serde_json::to_string(&next)?
            ],
        )?;
        tx.commit()?;
        Ok((envelope, next))
    }

    pub fn apply(&self, raw: &[u8]) -> Result<ApplyReceipt> {
        let envelope = Envelope::decode(raw)?;
        let tx = self.transaction()?;
        // Current owner/pair state is checked under the same write transaction
        // BEFORE replay lookup. A revoked or replaced grant cannot reuse a proof.
        let (grant, key) = self.pair(&tx, envelope.body.pair_id)?;
        envelope.verify_current(&grant, &key)?;
        let fingerprint = Sha256Digest::hash(&envelope.encode()?);
        let old: Option<(String, String)> = tx
            .query_row(
                "SELECT sha,receipt FROM sync_inbox WHERE id=?1",
                [envelope.body.envelope_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((sha, receipt)) = old {
            if sha != fingerprint.to_string() {
                return Err("Retained synchronization envelope identity differs".into());
            }
            let result: ApplyReceipt = serde_json::from_str(&receipt)?;
            if result.envelope_id != envelope.body.envelope_id
                || result.envelope_sha256 != fingerprint
            {
                return Err("Retained import receipt identity differs".into());
            }
            tx.commit()?;
            return Ok(result);
        }
        self.capture(&tx)?;
        let mut receipt = ApplyReceipt {
            envelope_id: envelope.body.envelope_id,
            envelope_sha256: fingerprint,
            inserted_operations: 0,
            existing_operations: 0,
            conflicted_objects: Vec::new(),
        };
        for operation in &envelope.body.operations {
            if self.insert(&tx, operation)? {
                receipt.inserted_operations += 1;
            } else {
                receipt.existing_operations += 1;
            }
        }
        receipt.conflicted_objects = self.conflicts_on(&tx, &grant)?;
        tx.execute(
            "INSERT INTO sync_inbox VALUES(?1,?2,?3)",
            params![
                receipt.envelope_id.to_string(),
                fingerprint.to_string(),
                serde_json::to_string(&receipt)?
            ],
        )?;
        tx.commit()?;
        Ok(receipt)
    }

    pub fn frontier(&self, object_id: Uuid) -> Result<Vec<(Sha256Digest, Operation)>> {
        let mut q = self
            .store
            .connection
            .prepare("SELECT sha FROM sync_heads WHERE object_id=?1 ORDER BY sha")?;
        let names = q
            .query_map([object_id.to_string()], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        names
            .into_iter()
            .map(|sha| Ok((sha.parse()?, load(&self.store.connection, &sha)?)))
            .collect()
    }

    /// Explicit owner resolution joins the exact displayed conflict heads.
    /// Later concurrent edits remain a conflict rather than being discarded.
    pub fn resolve_owner(
        &self,
        object_id: Uuid,
        expected_heads: &[Sha256Digest],
        keep: Sha256Digest,
        at_ms: i64,
    ) -> Result<Sha256Digest> {
        let tx = self.transaction()?;
        self.capture(&tx)?;
        let heads = heads(&tx, object_id)?;
        let expected = expected_heads.iter().copied().collect::<BTreeSet<_>>();
        if heads.len() < 2 || heads != expected || !heads.contains(&keep) {
            return Err("Owner conflict view is stale or does not select a current branch".into());
        }
        let chosen = load(&tx, &keep.to_string())?;
        let mut record = chosen.record.clone();
        record.revision = heads
            .iter()
            .map(|sha| load(&tx, &sha.to_string()).map(|op| op.record.revision))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .max()
            .unwrap()
            .checked_add(1)
            .ok_or("Memory revision overflow")?;
        record.updated_ms = at_ms;
        let operation = Operation {
            version: 1,
            operation_id: Uuid::now_v7(),
            owner_id: self.authority.owner_id,
            domain_id: self.authority.domain_id,
            author_execution_desktop_id: self.authority.execution_desktop_id,
            source_execution_desktop_id: chosen.source_execution_desktop_id,
            origin: chosen.origin,
            parents: heads.into_iter().collect(),
            owner_resolution: true,
            record,
        };
        let sha = operation.sha256()?;
        self.insert(&tx, &operation)?;
        tx.commit()?;
        Ok(sha)
    }

    fn transaction(&self) -> Result<Transaction<'_>> {
        Ok(Transaction::new_unchecked(
            &self.store.connection,
            TransactionBehavior::Immediate,
        )?)
    }
    fn pair(&self, db: &Connection, id: Uuid) -> Result<(DesktopPairGrant, [u8; 32])> {
        let (revision, raw, key): (i64, String, Vec<u8>) = db.query_row(
            "SELECT revision,grant_json,credential FROM sync_pairs WHERE id=?1",
            [id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let grant: DesktopPairGrant = serde_json::from_str(&raw)?;
        grant.validate()?;
        if grant.pair_id != id
            || i64::try_from(grant.revision)? != revision
            || grant.owner_id != self.authority.owner_id
            || grant.domain_id != self.authority.domain_id
            || grant.local_execution_desktop_id != self.authority.execution_desktop_id
        {
            return Err("Pair authority does not match the current library".into());
        }
        Ok((
            grant,
            key.try_into()
                .map_err(|_| "Invalid retained pair credential")?,
        ))
    }

    fn capture(&self, db: &Connection) -> Result<usize> {
        let mut q=db.prepare("SELECT e.record,e.sha FROM entries e LEFT JOIN sync_observed s ON s.local_id=e.id AND s.revision=e.revision WHERE e.kind IN ('personal','knowledge') AND s.local_id IS NULL ORDER BY e.id,e.revision")?;
        let pending = q
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut count = 0;
        for (raw, sha) in pending {
            if Sha256Digest::hash(raw.as_bytes()).to_string() != sha {
                return Err("Local memory history integrity mismatch".into());
            }
            let record: Entry = serde_json::from_str(&raw)?;
            let origin: Option<String> = db
                .query_row(
                    "SELECT origin FROM sync_objects WHERE local_id=?1",
                    [&record.id],
                    |r| r.get(0),
                )
                .optional()?;
            let origin = if let Some(origin) = origin {
                serde_json::from_str(&origin)?
            } else {
                let (first, first_sha): (String, String) = db.query_row(
                    "SELECT record,sha FROM entries WHERE id=?1 AND revision=1",
                    [&record.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                if Sha256Digest::hash(first.as_bytes()).to_string() != first_sha {
                    return Err("Initial local record integrity mismatch".into());
                }
                let origin = ObjectOrigin {
                    object_id: Uuid::now_v7(),
                    execution_desktop_id: self.authority.execution_desktop_id,
                    native_id: record.id.clone(),
                    initial_record_sha256: first_sha.parse()?,
                    initial_canonical_record_sha256: Sha256Digest::hash(&serde_json::to_vec(
                        &serde_json::from_str::<Entry>(&first)?,
                    )?),
                };
                db.execute(
                    "INSERT INTO sync_objects VALUES(?1,?2,?3)",
                    params![
                        origin.object_id.to_string(),
                        record.id,
                        serde_json::to_string(&origin)?
                    ],
                )?;
                origin
            };
            let parents = if record.revision == 1 {
                Vec::new()
            } else {
                let prior: String = db.query_row(
                    "SELECT operation_sha FROM sync_observed WHERE local_id=?1 AND revision=?2",
                    params![record.id, record.revision - 1],
                    |r| r.get(0),
                )?;
                vec![prior.parse()?]
            };
            let operation = Operation {
                version: 1,
                operation_id: Uuid::now_v7(),
                owner_id: self.authority.owner_id,
                domain_id: self.authority.domain_id,
                author_execution_desktop_id: self.authority.execution_desktop_id,
                source_execution_desktop_id: self.authority.execution_desktop_id,
                origin,
                parents,
                owner_resolution: false,
                record,
            };
            let op_sha = operation.sha256()?;
            self.insert(db, &operation)?;
            db.execute(
                "INSERT OR IGNORE INTO sync_observed VALUES(?1,?2,?3,?4)",
                params![
                    operation.record.id,
                    operation.record.revision,
                    sha,
                    op_sha.to_string()
                ],
            )?;
            count += 1;
        }
        Ok(count)
    }

    fn insert(&self, db: &Connection, operation: &Operation) -> Result<bool> {
        let sha = operation.sha256()?;
        let raw = serde_json::to_string(operation)?;
        let old: Option<(String, String)> = db
            .query_row(
                "SELECT sha,record FROM sync_operations WHERE operation_id=?1",
                [operation.operation_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((old_sha, old_raw)) = old {
            if old_sha != sha.to_string() || old_raw != raw {
                return Err("Synchronization operation identity differs".into());
            }
            return Ok(false);
        }
        if operation.owner_id != self.authority.owner_id
            || operation.domain_id != self.authority.domain_id
        {
            return Err("Operation is outside the library owner/domain".into());
        }
        let mut maximum = 0;
        for parent in &operation.parents {
            let prior = load(db, &parent.to_string())?;
            if prior.origin != operation.origin
                || prior.owner_id != operation.owner_id
                || prior.domain_id != operation.domain_id
                || prior.record.kind != operation.record.kind
                || prior.record.project != operation.record.project
            {
                return Err("Operation parent changes object identity/scope".into());
            }
            if prior.record.status == "retired"
                && operation.record.status == "active"
                && !operation.owner_resolution
            {
                return Err("A retired memory cannot be reactivated without explicit owner conflict resolution".into());
            }
            maximum = maximum.max(prior.record.revision);
        }
        if operation.record.revision
            != maximum
                .checked_add(1)
                .ok_or("Synchronization revision overflow")?
        {
            return Err("Operation revision is not the next parent revision".into());
        }
        let existing: Option<(String, String)> = db
            .query_row(
                "SELECT local_id,origin FROM sync_objects WHERE object_id=?1",
                [operation.origin.object_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let local_id = if let Some((id, origin)) = existing {
            if serde_json::from_str::<ObjectOrigin>(&origin)? != operation.origin {
                return Err("Global object origin identity differs".into());
            }
            id
        } else {
            if !operation.parents.is_empty() {
                return Err("Object origin was not received before its revisions".into());
            }
            let mut id = operation.origin.native_id.clone();
            while db.query_row("SELECT EXISTS(SELECT 1 FROM entries WHERE id=?1 UNION ALL SELECT 1 FROM sync_objects WHERE local_id=?1)",[&id],|r|r.get::<_,bool>(0))? {
                id=format!("{}-{}",if operation.record.kind==Kind::Personal{"M"}else{"K"},&Sha256Digest::hash(Uuid::now_v7().as_bytes()).to_string()[..16]);
            }
            db.execute(
                "INSERT INTO sync_objects VALUES(?1,?2,?3)",
                params![
                    operation.origin.object_id.to_string(),
                    id,
                    serde_json::to_string(&operation.origin)?
                ],
            )?;
            id
        };
        db.execute(
            "INSERT INTO sync_operations(sha,operation_id,object_id,record) VALUES(?1,?2,?3,?4)",
            params![
                sha.to_string(),
                operation.operation_id.to_string(),
                operation.origin.object_id.to_string(),
                raw
            ],
        )?;
        for parent in &operation.parents {
            db.execute(
                "DELETE FROM sync_heads WHERE object_id=?1 AND sha=?2",
                params![operation.origin.object_id.to_string(), parent.to_string()],
            )?;
        }
        db.execute(
            "INSERT INTO sync_heads VALUES(?1,?2)",
            params![operation.origin.object_id.to_string(), sha.to_string()],
        )?;
        if heads(db, operation.origin.object_id)?.len() == 1 {
            self.project(db, &local_id, operation, sha)?;
        }
        Ok(true)
    }

    fn project(
        &self,
        db: &Connection,
        local_id: &str,
        operation: &Operation,
        sha: Sha256Digest,
    ) -> Result<()> {
        let mut record = operation.record.clone();
        record.id = local_id.into();
        if operation.source_execution_desktop_id != self.authority.execution_desktop_id {
            record.sources = record
                .sources
                .iter()
                .map(|source| {
                    if source.starts_with("https://")
                        || source.starts_with("http://")
                        || source.starts_with("desktop-source:")
                    {
                        source.clone()
                    } else {
                        format!(
                            "desktop-source:{}:{}",
                            operation.source_execution_desktop_id,
                            Sha256Digest::hash(source.as_bytes())
                        )
                    }
                })
                .collect();
            record.source = serde_json::json!({"synchronization_origin":{"object_id":operation.origin.object_id,"operation_sha256":sha,
                "execution_desktop_id":operation.source_execution_desktop_id,"original_source":operation.record.source,"original_sources":operation.record.sources}});
        }
        let raw = serde_json::to_string(&record)?;
        let mut digest = Sha256Digest::hash(raw.as_bytes());
        let old: Option<(String, String)> = db
            .query_row(
                "SELECT record,sha FROM entries WHERE id=?1 AND revision=?2",
                params![local_id, record.revision],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((original, original_sha)) = old {
            // A valid legacy serializer may use different JSON whitespace.
            // Verify its actual retained bytes and every typed field, retaining
            // that exact row/hash rather than rewriting historical evidence.
            if Sha256Digest::hash(original.as_bytes()).to_string() != original_sha {
                return Err("Retained memory revision integrity differs".into());
            }
            let existing: Entry = serde_json::from_str(&original)?;
            if serde_json::to_string(&existing)? != raw {
                return Err(
                    "Synchronization projection collides with retained memory history".into(),
                );
            }
            digest = original_sha.parse()?;
        } else {
            db.execute(
                "INSERT INTO entries VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    local_id,
                    record.revision,
                    record.kind.key(),
                    record.project,
                    record.status,
                    raw,
                    digest.to_string()
                ],
            )?;
            db.execute("INSERT INTO heads VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision",params![local_id,record.revision])?;
        }
        db.execute(
            "INSERT OR IGNORE INTO sync_observed VALUES(?1,?2,?3,?4)",
            params![
                local_id,
                record.revision,
                digest.to_string(),
                sha.to_string()
            ],
        )?;
        Ok(())
    }
    fn conflicts_on(&self, db: &Connection, grant: &DesktopPairGrant) -> Result<Vec<Uuid>> {
        let mut q=db.prepare("SELECT object_id FROM sync_heads GROUP BY object_id HAVING COUNT(*)>1 ORDER BY object_id")?;
        let ids = q
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|id| Ok(Uuid::parse_str(&id)?))
            .collect()
    }
}
fn heads(db: &Connection, object_id: Uuid) -> Result<BTreeSet<Sha256Digest>> {
    let mut q = db.prepare("SELECT sha FROM sync_heads WHERE object_id=?1 ORDER BY sha")?;
    let names = q
        .query_map([object_id.to_string()], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    names.into_iter().map(|s| Ok(s.parse()?)).collect()
}
fn load(db: &Connection, sha: &str) -> Result<Operation> {
    let parent: Sha256Digest = sha.parse()?;
    let raw: String = db
        .query_row(
            "SELECT record FROM sync_operations WHERE sha=?1",
            [sha],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ReconciliationError::MissingParent(parent))?;
    if Sha256Digest::hash(raw.as_bytes()).to_string() != sha {
        return Err("Retained synchronization operation integrity differs".into());
    }
    let operation: Operation = serde_json::from_str(&raw)?;
    operation.validate()?;
    Ok(operation)
}
fn rows(db: &Connection, query: &str, after: i64) -> Result<Vec<(i64, String)>> {
    let mut q = db.prepare(query)?;
    Ok(q.query_map([after], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::super::{Mode, Scope};
    use super::*;
    use std::{
        path::Path,
        sync::{Arc, Barrier},
        thread,
    };
    fn library(path: &Path) -> Store {
        std::fs::create_dir(path).unwrap();
        Store::open_with_short_references(&path.canonicalize().unwrap(), true).unwrap()
    }
    fn retain_fixture(name: &str, a: &Store, b: &Store, packets: &[&Envelope]) -> Result<()> {
        let Some(root) = std::env::var_os("LOCAL_AI_MEMORY_SYNC_TEST_EVIDENCE") else {
            return Ok(());
        };
        let path = std::path::PathBuf::from(root).join(format!("{name}-{}", Uuid::now_v7()));
        local_ai_host::private_fs::create_directory(&path)?;
        for (label, store) in [("a", a), ("b", b)] {
            store.connection.execute(
                "VACUUM INTO ?1",
                [path
                    .join(format!("{label}-library.sqlite"))
                    .to_str()
                    .unwrap()],
            )?;
            let aliases = Connection::open_with_flags(
                store.root.join("short-references.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            let mut q=aliases.prepare("SELECT namespace,prefix,ordinal,identity FROM short_refs ORDER BY namespace,prefix,ordinal")?;
            let values = q
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            std::fs::write(
                path.join(format!("{label}-aliases.json")),
                serde_json::to_vec_pretty(&values)?,
            )?;
        }
        for (index, packet) in packets.iter().enumerate() {
            std::fs::write(
                path.join(format!("envelope-{index}.json")),
                packet.encode()?,
            )?;
        }
        std::fs::write(
            path.join("scope.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
            "scope":"Two isolated synthetic owner libraries; fixture pair keys only; no user data, pairing or network effects",
            "fixture":name,"sources":{"core_sha256":Sha256Digest::hash(include_bytes!("persistent_memory_sync.rs")),
                "protocol_sha256":Sha256Digest::hash(include_bytes!("persistent_memory_sync_protocol.rs"))}}))?,
        )?;
        Ok(())
    }

    fn scope(chat: &str) -> Scope {
        Scope {
            project: "demo".into(),
            chat: chat.into(),
            source: serde_json::json!({"fixture":"synthetic owner data"}),
        }
    }
    fn authority_pair() -> (
        ExecutionDesktopLibrary,
        ExecutionDesktopLibrary,
        DesktopPairGrant,
        DesktopPairGrant,
    ) {
        let owner = OwnerId::new();
        let domain = Uuid::now_v7();
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        let pair = Uuid::now_v7();
        let authority = |desktop| ExecutionDesktopLibrary {
            owner_id: owner,
            domain_id: domain,
            execution_desktop_id: desktop,
        };
        let grant = |local, peer| DesktopPairGrant {
            pair_id: pair,
            revision: 1,
            owner_id: owner,
            domain_id: domain,
            local_execution_desktop_id: local,
            peer_execution_desktop_id: peer,
            personal: true,
            knowledge_projects: BTreeSet::from(["demo".into()]),
            active: true,
        };
        (authority(a), authority(b), grant(a, b), grant(b, a))
    }
    fn packet(sender: &LibrarySync<'_>, pair: Uuid) -> Envelope {
        sender
            .export(
                pair,
                Uuid::now_v7(),
                Cursor {
                    pair_revision: 1,
                    after_sequence: 0,
                },
                protocol::MAX_OPERATIONS,
            )
            .unwrap()
            .0
    }
    #[test]
    fn two_real_libraries_preserve_offline_edits_delete_conflicts_owner_resolution_and_replay() {
        let temp = tempfile::tempdir().unwrap();
        let a = library(&temp.path().join("a"));
        let b = library(&temp.path().join("b"));
        let (aa, ab, ga, gb) = authority_pair();
        let b_desktop = ab.execution_desktop_id;
        let sa = LibrarySync::open(&a, aa).unwrap();
        let sb = LibrarySync::open(&b, ab).unwrap();
        let key = [13; 32];
        sa.install_owner_pair(ga.clone(), &key).unwrap();
        sb.install_owner_pair(gb, &key).unwrap();
        let saved = a
            .write_selected(
                &scope("owner-a"),
                "add",
                Kind::Knowledge,
                Mode::Add,
                None,
                "Keep source uncertainty",
                &["r1".into()],
                1,
            )
            .unwrap();
        let id = saved["id"].as_str().unwrap();
        let original = a.list("demo", None, true).unwrap().pop().unwrap();
        let local_alias = a.public_id(&original).unwrap();
        let initial = packet(&sa, ga.pair_id);
        let receipt = sb.apply(&initial.encode().unwrap()).unwrap();
        assert_eq!(receipt.inserted_operations, 1);
        assert_eq!(sb.apply(&initial.encode().unwrap()).unwrap(), receipt);
        let imported = b.list("demo", None, false).unwrap().pop().unwrap();
        assert!(imported.sources[0].starts_with("desktop-source:"));
        assert_eq!(
            imported.source["synchronization_origin"]["original_sources"][0],
            "r1"
        );
        let b_id = imported.id.clone();
        let b_alias = b.public_id(&imported).unwrap();
        let object = initial.body.operations[0].origin.object_id;
        let barrier = Arc::new(Barrier::new(2));
        let mut workers = Vec::new();
        for (root, id, retire, chat) in [
            (a.root.clone(), id.to_owned(), false, "editor-a"),
            (b.root.clone(), b_id.clone(), true, "editor-b"),
        ] {
            let barrier = barrier.clone();
            workers.push(thread::spawn(move || {
                let store = Store::open_with_short_references(&root, false).unwrap();
                let scope = scope(chat);
                store.read(&scope, &id).unwrap().unwrap();
                barrier.wait();
                let sources = if retire {
                    vec!["r1".into()]
                } else {
                    Vec::new()
                };
                store
                    .write_selected(
                        &scope,
                        chat,
                        Kind::Knowledge,
                        if retire { Mode::Retire } else { Mode::Replace },
                        Some(&id),
                        if retire {
                            ""
                        } else {
                            "Newer timestamp must not win a conflict"
                        },
                        &sources,
                        if retire { 2 } else { 1000 },
                    )
                    .unwrap()
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let retried = sa
            .export(
                ga.pair_id,
                initial.body.envelope_id,
                Cursor {
                    pair_revision: 1,
                    after_sequence: 0,
                },
                128,
            )
            .unwrap()
            .0;
        assert_eq!(retried.encode().unwrap(), initial.encode().unwrap());
        assert!(
            sa.export(
                ga.pair_id,
                initial.body.envelope_id,
                Cursor {
                    pair_revision: 1,
                    after_sequence: 0
                },
                1
            )
            .is_err()
        );
        let a_changes = packet(&sa, ga.pair_id);
        let b_changes = packet(&sb, ga.pair_id);
        assert_eq!(
            sb.apply(&a_changes.encode().unwrap())
                .unwrap()
                .conflicted_objects,
            vec![object]
        );
        assert_eq!(
            sa.apply(&b_changes.encode().unwrap())
                .unwrap()
                .conflicted_objects,
            vec![object]
        );
        assert_eq!(sa.frontier(object).unwrap().len(), 2);
        assert_eq!(sb.frontier(object).unwrap().len(), 2);
        assert!(b.list("demo", None, false).unwrap().is_empty()); // local deletion remains local until owner resolution.
        let frontier = sa.frontier(object).unwrap();
        let keep = frontier
            .iter()
            .find(|(_, op)| op.record.status == "retired")
            .unwrap()
            .0;
        let heads = frontier.iter().map(|(sha, _)| *sha).collect::<Vec<_>>();
        assert!(sa.resolve_owner(object, &heads[..1], keep, 500).is_err());
        sa.resolve_owner(object, &heads, keep, 500).unwrap();
        let retained = a.list("demo", Some(&Kind::Knowledge), true).unwrap();
        assert!(retained[0].sources[0].starts_with(&format!("desktop-source:{b_desktop}:")));
        assert_eq!(
            retained[0].source["synchronization_origin"]["original_sources"][0],
            "r1"
        );
        sb.apply(&packet(&sa, ga.pair_id).encode().unwrap())
            .unwrap();
        assert!(a.list("demo", None, false).unwrap().is_empty());
        assert!(b.list("demo", None, false).unwrap().is_empty());
        assert_eq!(
            sa.frontier(object).unwrap()[0].0,
            sb.frontier(object).unwrap()[0].0
        );
        let (retired_sha, retired_op) = sa.frontier(object).unwrap().pop().unwrap();
        let mut attempted_revival = retired_op;
        attempted_revival.operation_id = Uuid::now_v7();
        attempted_revival.parents = vec![retired_sha];
        attempted_revival.owner_resolution = false;
        attempted_revival.record.revision += 1;
        attempted_revival.record.status = "active".into();
        let mut body = initial.body.clone();
        body.envelope_id = Uuid::now_v7();
        body.operations = vec![attempted_revival];
        let revival = Envelope::sign(body, &ga, &key).unwrap();
        assert!(sb.apply(&revival.encode().unwrap()).is_err());
        sb.apply(&initial.encode().unwrap()).unwrap();
        assert!(b.list("demo", None, false).unwrap().is_empty());
        assert_eq!(a.canonical_id(&local_alias).unwrap(), id);
        assert_eq!(b.canonical_id(&b_alias).unwrap(), b_id);
        // Offline work remains fully local and survives a library reopen.
        a.write_selected(
            &scope("offline"),
            "offline-add",
            Kind::Personal,
            Mode::Add,
            None,
            "Personal fact remains offline",
            &[],
            1001,
        )
        .unwrap();
        assert_eq!(
            a.list("another-project", Some(&Kind::Personal), false)
                .unwrap()
                .len(),
            1
        );
        assert!(
            b.list("demo", Some(&Kind::Personal), false)
                .unwrap()
                .is_empty()
        );
        sb.apply(&packet(&sa, ga.pair_id).encode().unwrap())
            .unwrap();
        assert_eq!(
            b.list("another-project", Some(&Kind::Personal), false)
                .unwrap()
                .len(),
            1
        );
        let reopened = Store::open_with_short_references(b.root(), true).unwrap();
        assert_eq!(
            reopened
                .list("another-project", Some(&Kind::Personal), false)
                .unwrap()
                .len(),
            1
        );
        retain_fixture(
            "edit-delete-owner-resolution-offline",
            &a,
            &b,
            &[&initial, &a_changes, &b_changes],
        )
        .unwrap();
    }

    #[test]
    fn missing_parent_rolls_back_the_whole_page_and_recovers_after_verified_history() {
        let temp = tempfile::tempdir().unwrap();
        let a = library(&temp.path().join("a"));
        let b = library(&temp.path().join("b"));
        let (aa, ab, ga, gb) = authority_pair();
        let sa = LibrarySync::open(&a, aa).unwrap();
        let sb = LibrarySync::open(&b, ab).unwrap();
        let key = [43; 32];
        sa.install_owner_pair(ga.clone(), &key).unwrap();
        sb.install_owner_pair(gb, &key).unwrap();
        let scope = scope("writer");
        let first = a
            .write_selected(
                &scope,
                "add",
                Kind::Knowledge,
                Mode::Add,
                None,
                "Initial scoped fact",
                &[],
                1,
            )
            .unwrap();
        let id = first["id"].as_str().unwrap();
        a.read(&scope, id).unwrap().unwrap();
        a.write_selected(
            &scope,
            "edit",
            Kind::Knowledge,
            Mode::Replace,
            Some(id),
            "Revised scoped fact",
            &[],
            2,
        )
        .unwrap();
        a.write_selected(
            &scope,
            "personal",
            Kind::Personal,
            Mode::Add,
            None,
            "Independent initial personal fact",
            &[],
            3,
        )
        .unwrap();
        let full = packet(&sa, ga.pair_id);
        let initial = full
            .body
            .operations
            .iter()
            .find(|op| op.record.kind == Kind::Personal)
            .unwrap()
            .clone();
        let child = full
            .body
            .operations
            .iter()
            .find(|op| op.record.kind == Kind::Knowledge && op.record.revision == 2)
            .unwrap()
            .clone();
        let mut body = full.body.clone();
        body.envelope_id = Uuid::now_v7();
        body.operations = vec![initial, child.clone()];
        let incomplete = Envelope::sign(body, &ga, &key).unwrap();
        let error = sb.apply(&incomplete.encode().unwrap()).unwrap_err();
        assert!(
            matches!(error.downcast_ref::<ReconciliationError>(),Some(ReconciliationError::MissingParent(sha)) if *sha==child.parents[0])
        );
        assert!(b.list("demo", None, true).unwrap().is_empty());
        for table in [
            "sync_operations",
            "sync_objects",
            "sync_heads",
            "sync_inbox",
        ] {
            assert_eq!(
                b.connection
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        retain_fixture("missing-parent-rejected", &a, &b, &[&incomplete]).unwrap();
        // Correct history order repairs the exact missing dependency; the failed
        // envelope has no saved success receipt and can then be retried safely.
        sb.apply(&full.encode().unwrap()).unwrap();
        let replay = sb.apply(&incomplete.encode().unwrap()).unwrap();
        assert_eq!(replay.inserted_operations, 0);
        assert_eq!(replay.existing_operations, 2);
        assert_eq!(b.list("demo", None, false).unwrap().len(), 2);
        assert!(
            b.list("demo", Some(&Kind::Knowledge), false).unwrap()[0]
                .text
                .contains("Revised")
        );
        retain_fixture("missing-parent-recovered", &a, &b, &[&full, &incomplete]).unwrap();
    }

    #[test]
    fn identical_legacy_native_ids_from_different_libraries_never_merge_or_retarget_aliases() {
        let temp = tempfile::tempdir().unwrap();
        let a = library(&temp.path().join("a"));
        let b = library(&temp.path().join("b"));
        a.write_selected(
            &scope("a"),
            "seed",
            Kind::Knowledge,
            Mode::Add,
            None,
            "Origin A finding",
            &[],
            1,
        )
        .unwrap();
        let first = a.list("demo", None, false).unwrap().pop().unwrap();
        let alias_a = a.public_id(&first).unwrap();
        // Two valid synthetic legacy snapshots intentionally collide in native
        // ID, while their origin records and owner-local aliases remain distinct.
        let mut collision = first.clone();
        collision.text = "Origin B unrelated finding".into();
        // Valid legacy rows need not use the current serializer's whitespace.
        let raw = serde_json::to_string_pretty(&collision).unwrap();
        b.connection
            .execute(
                "INSERT INTO entries VALUES(?1,1,'knowledge','demo','active',?2,?3)",
                params![
                    collision.id,
                    raw,
                    Sha256Digest::hash(raw.as_bytes()).to_string()
                ],
            )
            .unwrap();
        b.connection
            .execute("INSERT INTO heads VALUES(?1,1)", [&collision.id])
            .unwrap();
        let alias_b = b.public_id(&collision).unwrap();
        let (aa, ab, ga, gb) = authority_pair();
        let sa = LibrarySync::open(&a, aa).unwrap();
        let sb = LibrarySync::open(&b, ab).unwrap();
        sa.install_owner_pair(ga.clone(), &[7; 32]).unwrap();
        sb.install_owner_pair(gb, &[7; 32]).unwrap();
        let a_packet = packet(&sa, ga.pair_id);
        let b_packet = packet(&sb, ga.pair_id);
        let retained_before: String = b
            .connection
            .query_row(
                "SELECT record FROM entries WHERE id=?1 AND revision=1",
                [&collision.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(retained_before, raw); // Pretty legacy bytes are never canonicalized in-place.
        let mut different = a_packet.body.operations[0].clone();
        different.record.text = "Different content must still be rejected".into();
        assert!(
            sa.project(
                &a.connection,
                &first.id,
                &different,
                a_packet.body.operations[0].sha256().unwrap()
            )
            .is_err()
        );
        assert_eq!(
            a.list("demo", None, false).unwrap()[0].text,
            "Origin A finding"
        );
        assert_ne!(
            a_packet.body.operations[0].origin.object_id,
            b_packet.body.operations[0].origin.object_id
        );
        assert_ne!(
            a_packet.body.operations[0].origin.initial_record_sha256,
            b_packet.body.operations[0].origin.initial_record_sha256
        );
        sa.apply(&b_packet.encode().unwrap()).unwrap();
        sb.apply(&a_packet.encode().unwrap()).unwrap();
        assert_eq!(a.list("demo", None, false).unwrap().len(), 2);
        assert_eq!(b.list("demo", None, false).unwrap().len(), 2);
        assert_eq!(
            a.read(&scope("verify-a"), &alias_a).unwrap().unwrap().text,
            "Origin A finding"
        );
        assert_eq!(
            b.read(&scope("verify-b"), &alias_b).unwrap().unwrap().text,
            "Origin B unrelated finding"
        );
        for op in a_packet
            .body
            .operations
            .iter()
            .chain(&b_packet.body.operations)
        {
            assert!(op.record.id.starts_with("K-"));
        }
        retain_fixture(
            "legacy-id-collision-aliases",
            &a,
            &b,
            &[&a_packet, &b_packet],
        )
        .unwrap();
    }

    #[test]
    fn current_owner_pair_scope_mac_revocation_bounds_and_changed_replay_are_enforced_atomically() {
        let temp = tempfile::tempdir().unwrap();
        let a = library(&temp.path().join("a"));
        let b = library(&temp.path().join("b"));
        let (aa, ab, ga, mut gb) = authority_pair();
        let sa = LibrarySync::open(&a, aa).unwrap();
        let sb = LibrarySync::open(&b, ab).unwrap();
        let key = [31; 32];
        sa.install_owner_pair(ga.clone(), &key).unwrap();
        sb.install_owner_pair(gb.clone(), &key).unwrap();
        a.write_selected(
            &scope("a"),
            "personal",
            Kind::Personal,
            Mode::Add,
            None,
            "Synthetic personal fact",
            &[],
            1,
        )
        .unwrap();
        let envelope = packet(&sa, ga.pair_id);
        let raw = envelope.encode().unwrap();
        let mut tampered = envelope.clone();
        tampered.body.operations[0].record.text = "Tampered operation".into();
        assert!(sb.apply(&tampered.encode().unwrap()).is_err());
        assert!(b.list("demo", None, true).unwrap().is_empty());
        let mut wrong = envelope.clone();
        wrong.body.to_execution_desktop_id = Uuid::now_v7();
        assert!(sb.apply(&wrong.encode().unwrap()).is_err());
        assert!(
            sb.apply(&vec![0; protocol::MAX_ENVELOPE_BYTES + 1])
                .is_err()
        );
        let receipt = sb.apply(&raw).unwrap();
        assert_eq!(sb.apply(&raw).unwrap(), receipt);
        let mut changed = envelope.body.clone();
        changed.operations.clear();
        let signed = Envelope::sign(changed, &ga, &key).unwrap();
        assert!(sb.apply(&signed.encode().unwrap()).is_err());
        gb.revision = 2;
        gb.active = false;
        sb.install_owner_pair(gb.clone(), &key).unwrap();
        let before = b.revision("demo").unwrap();
        assert!(sb.apply(&raw).is_err());
        assert_eq!(b.revision("demo").unwrap(), before);
        gb.revision = 3;
        gb.active = true;
        gb.personal = false;
        sb.install_owner_pair(gb, &key).unwrap();
        let mut refreshed = ga.clone();
        refreshed.revision = 3;
        sa.install_owner_pair(refreshed, &key).unwrap();
        let denied = sa
            .export(
                ga.pair_id,
                Uuid::now_v7(),
                Cursor {
                    pair_revision: 3,
                    after_sequence: 0,
                },
                128,
            )
            .unwrap()
            .0;
        assert!(sb.apply(&denied.encode().unwrap()).is_err());
        assert_eq!(b.revision("demo").unwrap(), before);
        assert!(
            sa.export(
                ga.pair_id,
                Uuid::now_v7(),
                Cursor {
                    pair_revision: 1,
                    after_sequence: 0
                },
                128
            )
            .is_err()
        );
        retain_fixture(
            "current-pair-proof-revocation-scope",
            &a,
            &b,
            &[&envelope, &tampered, &wrong, &denied],
        )
        .unwrap();
    }
}
