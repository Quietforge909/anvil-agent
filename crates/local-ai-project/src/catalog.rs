use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use local_ai_core::{ActionId, ProjectId, Sha256Digest};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::Serialize;
use thiserror::Error;

use crate::{
    FileReadability, GitObservation, IncrementalRefreshReport, NativeProjectSource, ProjectFile,
    ProjectFileMaterializationReceipt, ProjectIndexLimits, ProjectMutationReceipt,
    ProjectMutationStatus, ProjectMutationTicket, ProjectSnapshot, ProjectSnapshotDelta,
    ProjectSourceError,
    parser::{ProjectParseError, build_snapshot, reusable_snapshot_report, snapshot_identity_matches},
    retrieval::context_pack_identity_matches,
    source::ProjectScan,
};

const APPLICATION_ID: i64 = 0x4c_41_49_50;
const SCHEMA_VERSION: i64 = 1;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const SNAPSHOT_CACHE_ENTRIES: usize = 4;
const SNAPSHOT_CACHE_JSON_BYTES: usize = 256 * 1024 * 1024;
thread_local! {
    // Source and workbench catalogs alternate during a turn. Keep a bounded
    // set of shared immutable graphs rather than evicting and deep-cloning
    // the large graph on each small-catalog read. Actual stored bytes are
    // hashed before every lookup; a cache hit never replaces source checks.
    static DECODED_SNAPSHOTS: RefCell<VecDeque<(Sha256Digest, usize, Arc<ProjectSnapshot>)>> = const { RefCell::new(VecDeque::new()) };
}

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS project_schema (
    version INTEGER PRIMARY KEY CHECK(version > 0),
    installed_at TEXT NOT NULL CHECK(length(installed_at) > 0)
) STRICT;

CREATE TABLE IF NOT EXISTS project_file_inspections (
    path TEXT PRIMARY KEY,
    sha256 BLOB NOT NULL CHECK(length(sha256) = 32),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;

CREATE TABLE IF NOT EXISTS project_snapshots (
    snapshot_sha256 BLOB PRIMARY KEY CHECK(length(snapshot_sha256) = 32),
    project_id BLOB NOT NULL CHECK(length(project_id) = 16),
    workspace_revision BLOB NOT NULL CHECK(length(workspace_revision) = 32),
    manifest_sha256 BLOB NOT NULL CHECK(length(manifest_sha256) = 32),
    observed_at TEXT NOT NULL CHECK(length(observed_at) > 0),
    snapshot_json TEXT NOT NULL CHECK(json_valid(snapshot_json)),
    snapshot_json_sha256 BLOB NOT NULL CHECK(length(snapshot_json_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS project_snapshots_by_project_revision
ON project_snapshots(project_id, workspace_revision, observed_at);

CREATE TABLE IF NOT EXISTS project_heads (
    project_id BLOB PRIMARY KEY CHECK(length(project_id) = 16),
    snapshot_sha256 BLOB NOT NULL REFERENCES project_snapshots(snapshot_sha256),
    workspace_revision BLOB NOT NULL CHECK(length(workspace_revision) = 32),
    context_current INTEGER NOT NULL CHECK(context_current IN (0, 1)),
    updated_at TEXT NOT NULL CHECK(length(updated_at) > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS project_mutation_tickets (
    action_id BLOB PRIMARY KEY CHECK(length(action_id) = 16),
    ticket_sha256 BLOB NOT NULL UNIQUE CHECK(length(ticket_sha256) = 32),
    project_id BLOB NOT NULL CHECK(length(project_id) = 16),
    path TEXT NOT NULL CHECK(length(path) BETWEEN 1 AND 4096),
    prior_snapshot_sha256 BLOB NOT NULL REFERENCES project_snapshots(snapshot_sha256),
    prior_workspace_revision BLOB NOT NULL CHECK(length(prior_workspace_revision) = 32),
    prior_path_sha256 BLOB CHECK(prior_path_sha256 IS NULL OR length(prior_path_sha256) = 32),
    prior_path_bytes INTEGER CHECK(prior_path_bytes IS NULL OR prior_path_bytes >= 0),
    status TEXT NOT NULL CHECK(status IN (
        'prepared', 'published_pending_refresh', 'refreshed', 'canceled'
    )),
    workspace_mutated INTEGER NOT NULL CHECK(workspace_mutated IN (0, 1)),
    context_current INTEGER NOT NULL CHECK(context_current IN (0, 1)),
    receipt_json TEXT CHECK(receipt_json IS NULL OR json_valid(receipt_json)),
    prepared_at TEXT NOT NULL CHECK(length(prepared_at) > 0),
    updated_at TEXT NOT NULL CHECK(length(updated_at) > 0)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS project_mutations_pending
ON project_mutation_tickets(project_id, status, prepared_at);

CREATE TABLE IF NOT EXISTS project_source_provenance (
    project_id BLOB NOT NULL CHECK(length(project_id) = 16),
    path TEXT NOT NULL CHECK(length(path) BETWEEN 1 AND 4096),
    registered_sha256 BLOB NOT NULL CHECK(length(registered_sha256) = 32),
    registered_bytes INTEGER NOT NULL CHECK(registered_bytes >= 0),
    registered_at TEXT NOT NULL CHECK(length(registered_at) > 0),
    PRIMARY KEY(project_id, path)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER IF NOT EXISTS project_source_provenance_reject_update
BEFORE UPDATE ON project_source_provenance BEGIN
    SELECT RAISE(ABORT, 'project source provenance is immutable');
END;
CREATE TRIGGER IF NOT EXISTS project_source_provenance_reject_delete
BEFORE DELETE ON project_source_provenance BEGIN
    SELECT RAISE(ABORT, 'project source provenance is immutable');
END;

CREATE TABLE IF NOT EXISTS project_mutation_events (
    event_seq INTEGER PRIMARY KEY,
    action_id BLOB NOT NULL REFERENCES project_mutation_tickets(action_id),
    status TEXT NOT NULL CHECK(status IN (
        'prepared', 'published_pending_refresh', 'refreshed', 'canceled'
    )),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    record_sha256 BLOB NOT NULL CHECK(length(record_sha256) = 32),
    occurred_at TEXT NOT NULL CHECK(length(occurred_at) > 0)
) STRICT;

CREATE TRIGGER IF NOT EXISTS project_mutation_events_reject_update
BEFORE UPDATE ON project_mutation_events BEGIN
    SELECT RAISE(ABORT, 'project mutation events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS project_mutation_events_reject_delete
BEFORE DELETE ON project_mutation_events BEGIN
    SELECT RAISE(ABORT, 'project mutation events are append-only');
END;

CREATE TABLE IF NOT EXISTS current_project_text (
    project_id BLOB NOT NULL CHECK(length(project_id) = 16),
    path TEXT NOT NULL CHECK(length(path) BETWEEN 1 AND 4096),
    workspace_revision BLOB NOT NULL CHECK(length(workspace_revision) = 32),
    source_sha256 BLOB NOT NULL CHECK(length(source_sha256) = 32),
    content TEXT NOT NULL,
    PRIMARY KEY(project_id, path)
) STRICT, WITHOUT ROWID;

CREATE VIRTUAL TABLE IF NOT EXISTS project_text_fts USING fts5(
    project_id UNINDEXED,
    path,
    content,
    tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS project_context_packs (
    pack_sha256 BLOB PRIMARY KEY CHECK(length(pack_sha256) = 32),
    project_id BLOB NOT NULL CHECK(length(project_id) = 16),
    workspace_revision BLOB NOT NULL CHECK(length(workspace_revision) = 32),
    pack_json TEXT NOT NULL CHECK(json_valid(pack_json)),
    pack_json_sha256 BLOB NOT NULL CHECK(length(pack_json_sha256) = 32),
    created_at TEXT NOT NULL CHECK(length(created_at) > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS project_scip_bundles (
    payload_sha256 BLOB PRIMARY KEY CHECK(length(payload_sha256) = 32),
    project_id BLOB NOT NULL CHECK(length(project_id) = 16),
    workspace_revision BLOB NOT NULL CHECK(length(workspace_revision) = 32),
    producer TEXT NOT NULL CHECK(length(producer) BETWEEN 1 AND 512),
    producer_version TEXT NOT NULL CHECK(length(producer_version) BETWEEN 1 AND 512),
    normalized_json TEXT NOT NULL CHECK(json_valid(normalized_json)),
    normalized_sha256 BLOB NOT NULL CHECK(length(normalized_sha256) = 32),
    installed_at TEXT NOT NULL CHECK(length(installed_at) > 0)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER IF NOT EXISTS project_snapshots_reject_update
BEFORE UPDATE ON project_snapshots BEGIN
    SELECT RAISE(ABORT, 'project snapshots are immutable');
END;
CREATE TRIGGER IF NOT EXISTS project_snapshots_reject_delete
BEFORE DELETE ON project_snapshots BEGIN
    SELECT RAISE(ABORT, 'project snapshots are immutable');
END;
CREATE TRIGGER IF NOT EXISTS project_context_packs_reject_update
BEFORE UPDATE ON project_context_packs BEGIN
    SELECT RAISE(ABORT, 'project context packs are immutable');
END;
CREATE TRIGGER IF NOT EXISTS project_context_packs_reject_delete
BEFORE DELETE ON project_context_packs BEGIN
    SELECT RAISE(ABORT, 'project context packs are immutable');
END;
";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LexicalCandidate {
    pub path: String,
    pub rank_millionths: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExactTextCandidate {
    pub path: String,
    pub first_byte: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StoredScipBundle {
    pub payload_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub producer: String,
    pub producer_version: String,
    pub normalized_json: String,
    pub normalized_sha256: Sha256Digest,
}

/// Controller-owned evidence for one validated read. This is request-scoped
/// derived state; the database and complete source revision are checked again
/// before its context is delivered.
#[derive(Debug)]
pub(crate) struct SnapshotRead {
    snapshot: Arc<ProjectSnapshot>,
    record_sha256: Sha256Digest,
}

impl SnapshotRead {
    pub(crate) fn snapshot(&self) -> &ProjectSnapshot {
        &self.snapshot
    }
}

#[cfg(test)]
mod snapshot_read_tests;

pub struct ProjectCatalog {
    connection: Connection,
    project_id: ProjectId,
    source: NativeProjectSource,
    limits: ProjectIndexLimits,
    state_path: PathBuf,
}

impl ProjectCatalog {
    pub fn open(
        state_path: impl AsRef<Path>,
        project_id: ProjectId,
        project_root: impl AsRef<Path>,
        limits: ProjectIndexLimits,
        installed_at: &str,
    ) -> Result<Self, ProjectCatalogError> {
        if installed_at.is_empty() {
            return Err(ProjectCatalogError::InvalidTimestamp);
        }
        let source = NativeProjectSource::open(project_root, limits)?;
        let state_path = validate_state_path(state_path.as_ref(), source.root())?;
        let connection = Connection::open_with_flags(
            &state_path,
            OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(BUSY_TIMEOUT)?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        let application_id: i64 =
            connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
        if application_id == 0 {
            connection.pragma_update(None, "application_id", APPLICATION_ID)?;
        } else if application_id != APPLICATION_ID {
            return Err(ProjectCatalogError::WrongApplicationId(application_id));
        }
        connection.execute_batch(SCHEMA)?;
        let version: Option<i64> = connection
            .query_row("SELECT version FROM project_schema", [], |row| row.get(0))
            .optional()?;
        match version {
            None => {
                connection.execute(
                    "INSERT INTO project_schema(version, installed_at) VALUES(?1, ?2)",
                    params![SCHEMA_VERSION, installed_at],
                )?;
            }
            Some(SCHEMA_VERSION) => {}
            Some(other) => return Err(ProjectCatalogError::UnsupportedSchema(other)),
        }
        // SQLite creates WAL/SHM with native inherited ACLs. Only catalogs
        // explicitly housed in an owner-private state directory acquire the
        // same protected custody as that directory before being returned.
        #[cfg(windows)]
        protect_private_catalog_files(&state_path)?;
        Ok(Self {
            connection,
            project_id,
            source,
            limits,
            state_path,
        })
    }

    #[must_use]
    pub const fn project_id(&self) -> ProjectId {
        self.project_id
    }

    #[must_use]
    pub fn project_root(&self) -> &Path {
        self.source.root()
    }

    #[must_use]
    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    #[must_use]
    pub const fn limits(&self) -> ProjectIndexLimits {
        self.limits
    }

    #[allow(clippy::too_many_lines)]
    pub fn refresh(
        &mut self,
        observed_at: &str,
    ) -> Result<IncrementalRefreshReport, ProjectCatalogError> {
        self.refresh_with_git(observed_at, GitObservation::unavailable())
    }

    #[allow(clippy::too_many_lines)]
    pub fn refresh_with_git(
        &mut self,
        observed_at: &str,
        git: GitObservation,
    ) -> Result<IncrementalRefreshReport, ProjectCatalogError> {
        if observed_at.is_empty() {
            return Err(ProjectCatalogError::InvalidTimestamp);
        }
        git.validate()
            .map_err(ProjectCatalogError::InvalidGitObservation)?;
        let previous = self.load_head_snapshot_read(false)?;
        self.mark_context_stale(observed_at)?;
        let explicit_paths = self.explicit_candidate_paths()?;
        let scan = self.source.scan_with_explicit_paths(&explicit_paths)?;
        let previous_snapshot=previous.as_ref().map(SnapshotRead::snapshot);
        if let Some(report)=reusable_snapshot_report(self.project_id,&scan,previous_snapshot,self.limits,&git) {
            // The graph and complete source scan are already verified. Avoid
            // cloning/serializing a potentially very large unchanged graph.
            // Recheck actual persisted bytes inside the write transaction and
            // retain text/FTS projection validation and repair exactly as below.
            let read=previous.as_ref().expect("reusable snapshot");
            let tx=self.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (json,expected):(String,Vec<u8>)=tx.query_row(
                "SELECT snapshot_json,snapshot_json_sha256 FROM project_snapshots WHERE snapshot_sha256=?1",
                [report.current_snapshot_sha256.as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?)))?;
            if Sha256Digest::hash(json.as_bytes())!=read.record_sha256
                || expected.as_slice()!=read.record_sha256.as_bytes() {
                return Err(ProjectCatalogError::CorruptSnapshot);
            }
            if !verified_text_projection_matches(&tx,self.project_id,report.current_workspace_revision,&scan)? {
                synchronize_text_projection(&tx,self.project_id,report.current_workspace_revision,&scan)?;
            }
            tx.execute("UPDATE project_heads SET snapshot_sha256=?2,workspace_revision=?3,context_current=1,updated_at=?4 WHERE project_id=?1",
                params![self.project_id.as_bytes().as_slice(),report.current_snapshot_sha256.as_bytes().as_slice(),report.current_workspace_revision.as_bytes().as_slice(),observed_at])?;
            tx.commit()?;return Ok(report);
        }
        let built = build_snapshot(
            self.project_id,
            &scan,
            previous_snapshot,
            observed_at.into(),
            self.limits,
            git,
        )
        .map_err(|error| map_parse_error(error, self.limits))?;
        let snapshot_json = serde_json::to_string(&built.snapshot)?;
        let snapshot_json_sha256 = Sha256Digest::hash(snapshot_json.as_bytes());
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((existing_json, existing_json_sha256)) = transaction
            .query_row(
                "SELECT snapshot_json, snapshot_json_sha256
                 FROM project_snapshots WHERE snapshot_sha256 = ?1",
                [built.snapshot.snapshot_sha256.as_bytes().as_slice()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
        {
            // Identical bytes are the snapshot just built from verified
            // source. Different/corrupt bytes take the full validation path,
            // including the retained canonical metadata for A -> B -> A.
            if existing_json != snapshot_json
                || existing_json_sha256.as_slice() != snapshot_json_sha256.as_bytes()
            {
                validate_existing_snapshot_reuse(
                    &existing_json,
                    &existing_json_sha256,
                    &built.snapshot,
                )?;
            }
        } else {
            transaction.execute(
                "INSERT INTO project_snapshots(
                    snapshot_sha256, project_id, workspace_revision, manifest_sha256,
                    observed_at, snapshot_json, snapshot_json_sha256
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    built.snapshot.snapshot_sha256.as_bytes().as_slice(),
                    self.project_id.as_bytes().as_slice(),
                    built.snapshot.workspace_revision.as_bytes().as_slice(),
                    built.snapshot.manifest_sha256.as_bytes().as_slice(),
                    observed_at,
                    snapshot_json,
                    snapshot_json_sha256.as_bytes().as_slice(),
                ],
            )?;
        }
        let reuse_verified_projection = built.report.unchanged
            && verified_text_projection_matches(
                &transaction,
                self.project_id,
                built.snapshot.workspace_revision,
                &scan,
            )?;
        if !reuse_verified_projection {
            synchronize_text_projection(&transaction,self.project_id,built.snapshot.workspace_revision,&scan)?;
        }
        transaction.execute(
            "INSERT INTO project_heads(
                project_id, snapshot_sha256, workspace_revision, context_current, updated_at
             ) VALUES(?1, ?2, ?3, 1, ?4)
             ON CONFLICT(project_id) DO UPDATE SET
                snapshot_sha256 = excluded.snapshot_sha256,
                workspace_revision = excluded.workspace_revision,
                context_current = 1,
                updated_at = excluded.updated_at",
            params![
                self.project_id.as_bytes().as_slice(),
                built.snapshot.snapshot_sha256.as_bytes().as_slice(),
                built.snapshot.workspace_revision.as_bytes().as_slice(),
                observed_at,
            ],
        )?;
        transaction.commit()?;
        Ok(built.report)
    }

    pub fn mark_context_stale(&self, updated_at: &str) -> Result<(), ProjectCatalogError> {
        if updated_at.is_empty() {
            return Err(ProjectCatalogError::InvalidTimestamp);
        }
        self.connection.execute(
            "UPDATE project_heads SET context_current = 0, updated_at = ?2
             WHERE project_id = ?1",
            params![self.project_id.as_bytes().as_slice(), updated_at],
        )?;
        Ok(())
    }

    /// Import exact controller-proven source paths when a candidate is moved
    /// into a fresh catalog. This is intentionally path-specific: a source
    /// file created through a settled model mutation remains visible even
    /// beneath a generic generated directory, while neighboring build output
    /// receives no such provenance and remains excluded.
    pub fn register_controller_source_paths(
        &mut self,
        paths: &[String],
        registered_at: &str,
    ) -> Result<usize, ProjectCatalogError> {
        if registered_at.is_empty() {
            return Err(ProjectCatalogError::InvalidTimestamp);
        }
        let mut unique = BTreeSet::new();
        let mut records = Vec::new();
        for path in paths {
            validate_mutation_path(path)?;
            if !unique.insert(path.clone()) {
                continue;
            }
            let Some((sha256, bytes)) = self
                .source
                .digest_regular_file(path, self.limits.max_opaque_file_bytes)?
            else {
                return Err(ProjectCatalogError::MissingProvenanceSource(path.clone()));
            };
            records.push((path.clone(), sha256, bytes));
        }
        if records.is_empty() {
            return Ok(0);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut inserted = 0_usize;
        for (path, sha256, bytes) in records {
            inserted = inserted.saturating_add(transaction.execute(
                "INSERT OR IGNORE INTO project_source_provenance(
                    project_id, path, registered_sha256, registered_bytes, registered_at
                 ) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    self.project_id.as_bytes().as_slice(),
                    path,
                    sha256.as_bytes().as_slice(),
                    i64::try_from(bytes)
                        .map_err(|_| ProjectCatalogError::ProvenanceSourceTooLarge)?,
                    registered_at,
                ],
            )?);
        }
        transaction.execute(
            "UPDATE project_heads SET context_current = 0, updated_at = ?2
             WHERE project_id = ?1",
            params![self.project_id.as_bytes().as_slice(), registered_at],
        )?;
        transaction.commit()?;
        Ok(inserted)
    }

    /// Return the exact source-path provenance retained by this catalog.
    /// Callers can carry this bounded list into a fresh candidate catalog.
    pub fn controller_source_paths(&self) -> Result<Vec<String>, ProjectCatalogError> {
        let mut retained = Vec::new();
        for path in self.explicit_candidate_paths()? {
            if self
                .source
                .digest_regular_file(&path, self.limits.max_opaque_file_bytes)?
                .is_some()
            {
                retained.push(path);
            }
        }
        Ok(retained)
    }

    pub fn prepare_mutation(
        &mut self,
        action_id: ActionId,
        path: &str,
        prepared_at: &str,
    ) -> Result<ProjectMutationTicket, ProjectCatalogError> {
        self.prepare_mutation_bound(action_id, path, prepared_at, true)
    }

    /// Prepare publication guarded by the caller's exact target preimage and
    /// atomic replacement. Other agents or tools may continuously change
    /// unrelated project files; their revision does not authorize this write.
    /// The retained snapshot anchors evidence, and settlement refreshes the
    /// complete project after publication (or reports pending refresh).
    pub fn prepare_target_mutation(
        &mut self,
        action_id: ActionId,
        path: &str,
        prepared_at: &str,
    ) -> Result<ProjectMutationTicket, ProjectCatalogError> {
        self.prepare_mutation_bound(action_id, path, prepared_at, false)
    }

    fn prepare_mutation_bound(
        &mut self,
        action_id: ActionId,
        path: &str,
        prepared_at: &str,
        verify_workspace: bool,
    ) -> Result<ProjectMutationTicket, ProjectCatalogError> {
        if prepared_at.is_empty() {
            return Err(ProjectCatalogError::InvalidTimestamp);
        }
        validate_mutation_path(path)?;
        if let Some(existing) = self.load_mutation_ticket(action_id)? {
            if existing.path != path || existing.project_id != self.project_id {
                return Err(ProjectCatalogError::MutationActionConflict(action_id));
            }
            return Ok(existing);
        }
        let snapshot = self
            .current_snapshot()?
            .ok_or(ProjectCatalogError::MissingSnapshot)?;
        if verify_workspace {
            let explicit_paths = self.explicit_candidate_paths()?;
            self.source
                .verify_revision_with_explicit_paths(snapshot.workspace_revision, &explicit_paths)?;
        }
        let prior_path = self
            .source
            .digest_regular_file(path, self.limits.max_opaque_file_bytes)?;
        let identity = serde_json::to_vec(&(
            "local-ai-project-mutation-ticket-v1",
            action_id,
            self.project_id,
            path,
            snapshot.snapshot_sha256,
            snapshot.workspace_revision,
            prior_path,
        ))?;
        let ticket = ProjectMutationTicket {
            action_id,
            ticket_sha256: Sha256Digest::hash(&identity),
            project_id: self.project_id,
            path: path.into(),
            prior_snapshot_sha256: snapshot.snapshot_sha256,
            prior_workspace_revision: snapshot.workspace_revision,
            prior_path_sha256: prior_path.map(|value| value.0),
            prior_path_bytes: prior_path.map(|value| value.1),
            status: ProjectMutationStatus::Prepared,
            prepared_at: prepared_at.into(),
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO project_mutation_tickets(
                action_id, ticket_sha256, project_id, path, prior_snapshot_sha256,
                prior_workspace_revision, prior_path_sha256, prior_path_bytes,
                status, workspace_mutated, context_current, receipt_json,
                prepared_at, updated_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'prepared', 0, 0, NULL, ?9, ?9)",
            params![
                action_id.as_bytes().as_slice(),
                ticket.ticket_sha256.as_bytes().as_slice(),
                self.project_id.as_bytes().as_slice(),
                path,
                snapshot.snapshot_sha256.as_bytes().as_slice(),
                snapshot.workspace_revision.as_bytes().as_slice(),
                ticket
                    .prior_path_sha256
                    .map(|digest| digest.as_bytes().to_vec()),
                ticket
                    .prior_path_bytes
                    .and_then(|value| i64::try_from(value).ok()),
                prepared_at,
            ],
        )?;
        transaction.execute(
            "UPDATE project_heads SET context_current = 0, updated_at = ?2
             WHERE project_id = ?1",
            params![self.project_id.as_bytes().as_slice(), prepared_at],
        )?;
        append_mutation_event(&transaction, action_id, ticket.status, &ticket, prepared_at)?;
        transaction.commit()?;
        Ok(ticket)
    }

    pub fn settle_mutation(
        &mut self,
        action_id: ActionId,
        caller_reports_published: bool,
        settled_at: &str,
    ) -> Result<ProjectMutationReceipt, ProjectCatalogError> {
        if settled_at.is_empty() {
            return Err(ProjectCatalogError::InvalidTimestamp);
        }
        let mut ticket = self
            .load_mutation_ticket(action_id)?
            .ok_or(ProjectCatalogError::UnknownMutation(action_id))?;
        if matches!(
            ticket.status,
            ProjectMutationStatus::Refreshed | ProjectMutationStatus::Canceled
        ) {
            return self.load_mutation_receipt(action_id);
        }

        let already_pending = ticket.status == ProjectMutationStatus::PublishedPendingRefresh;
        let mut workspace_mutated = caller_reports_published || already_pending;
        if !workspace_mutated {
            let current_path = self
                .source
                .digest_regular_file(&ticket.path, self.limits.max_opaque_file_bytes)?;
            let path_unchanged = current_path.map(|value| value.0) == ticket.prior_path_sha256
                && current_path.map(|value| value.1) == ticket.prior_path_bytes;
            let explicit_paths = self.explicit_candidate_paths()?;
            let scan = self.source.scan_with_explicit_paths(&explicit_paths)?;
            if path_unchanged && scan.workspace_revision == ticket.prior_workspace_revision {
                ticket.status = ProjectMutationStatus::Canceled;
                let receipt = ProjectMutationReceipt {
                    ticket: ticket.clone(),
                    workspace_mutated: false,
                    project_context_current: true,
                    reconciled_after_interruption: false,
                    current_snapshot_sha256: Some(ticket.prior_snapshot_sha256),
                    current_workspace_revision: Some(ticket.prior_workspace_revision),
                    current_manifest_sha256: Some(scan.manifest_sha256),
                    created_paths: Vec::new(),
                    changed_paths: Vec::new(),
                    deleted_paths: Vec::new(),
                    refresh_error: None,
                    settled_at: settled_at.into(),
                };
                self.finish_mutation(&receipt, settled_at)?;
                return Ok(receipt);
            }
            workspace_mutated = true;
        }

        if !already_pending {
            ticket.status = ProjectMutationStatus::PublishedPendingRefresh;
            self.mark_mutation_pending(&ticket, settled_at)?;
        }
        let reconciled_after_interruption = already_pending || !caller_reports_published;
        match self.refresh(settled_at) {
            Ok(report) => {
                let snapshot = self
                    .current_snapshot()?
                    .ok_or(ProjectCatalogError::MissingSnapshot)?;
                ticket.status = ProjectMutationStatus::Refreshed;
                let receipt = ProjectMutationReceipt {
                    ticket,
                    workspace_mutated,
                    project_context_current: true,
                    reconciled_after_interruption,
                    current_snapshot_sha256: Some(snapshot.snapshot_sha256),
                    current_workspace_revision: Some(snapshot.workspace_revision),
                    current_manifest_sha256: Some(snapshot.manifest_sha256),
                    created_paths: report.created_paths,
                    changed_paths: report.changed_paths,
                    deleted_paths: report.deleted_paths,
                    refresh_error: None,
                    settled_at: settled_at.into(),
                };
                self.finish_mutation(&receipt, settled_at)?;
                Ok(receipt)
            }
            Err(error) => {
                let receipt = ProjectMutationReceipt {
                    ticket,
                    workspace_mutated,
                    project_context_current: false,
                    reconciled_after_interruption,
                    current_snapshot_sha256: None,
                    current_workspace_revision: None,
                    current_manifest_sha256: None,
                    created_paths: Vec::new(),
                    changed_paths: Vec::new(),
                    deleted_paths: Vec::new(),
                    refresh_error: Some(refresh_error_category(&error).into()),
                    settled_at: settled_at.into(),
                };
                self.persist_pending_receipt(&receipt, settled_at)?;
                Ok(receipt)
            }
        }
    }

    pub fn reconcile_pending_mutations(
        &mut self,
        settled_at: &str,
    ) -> Result<Vec<ProjectMutationReceipt>, ProjectCatalogError> {
        let action_ids = {
            let mut statement = self.connection.prepare(
                "SELECT action_id FROM project_mutation_tickets
                 WHERE project_id = ?1 AND status IN ('prepared', 'published_pending_refresh')
                 ORDER BY prepared_at, action_id",
            )?;
            let rows = statement.query_map([self.project_id.as_bytes().as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut receipts = Vec::with_capacity(action_ids.len());
        for bytes in action_ids {
            let uuid = uuid::Uuid::from_slice(&bytes)
                .map_err(|_| ProjectCatalogError::CorruptMutationTicket)?;
            receipts.push(self.settle_mutation(ActionId::from_uuid(uuid), false, settled_at)?);
        }
        Ok(receipts)
    }

    /// Bind line-number edits to the last exact source shown by a file tool.
    pub fn record_file_inspection(
        &self,
        path: &str,
        sha256: Sha256Digest,
    ) -> Result<(), ProjectCatalogError> {
        let identity = serde_json::to_vec(&(path, sha256))?;
        self.connection.execute(
            "INSERT INTO project_file_inspections(path, sha256, integrity_sha256)
             VALUES(?1, ?2, ?3) ON CONFLICT(path) DO UPDATE SET
             sha256=excluded.sha256, integrity_sha256=excluded.integrity_sha256",
            params![
                path,
                sha256.as_bytes().as_slice(),
                Sha256Digest::hash(&identity).as_bytes().as_slice()
            ],
        )?;
        Ok(())
    }

    pub fn inspected_file_sha256(
        &self,
        path: &str,
    ) -> Result<Option<Sha256Digest>, ProjectCatalogError> {
        let row = self
            .connection
            .query_row(
                "SELECT sha256, integrity_sha256 FROM project_file_inspections WHERE path=?1",
                [path],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        let Some((sha, integrity)) = row else {
            return Ok(None);
        };
        let sha = digest_from_blob(&sha)?;
        let identity = serde_json::to_vec(&(path, sha))?;
        if Sha256Digest::hash(&identity).as_bytes().as_slice() != integrity {
            return Err(ProjectCatalogError::Integrity(
                "file inspection identity".into(),
            ));
        }
        Ok(Some(sha))
    }

    pub fn load_mutation_ticket(
        &self,
        action_id: ActionId,
    ) -> Result<Option<ProjectMutationTicket>, ProjectCatalogError> {
        let row = self
            .connection
            .query_row(
                "SELECT ticket_sha256, project_id, path, prior_snapshot_sha256,
                    prior_workspace_revision, prior_path_sha256, prior_path_bytes,
                    status, prepared_at
             FROM project_mutation_tickets WHERE action_id = ?1",
                [action_id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, Option<Vec<u8>>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            ticket_sha,
            project,
            path,
            prior_snapshot,
            prior_revision,
            prior_path,
            prior_bytes,
            status,
            prepared_at,
        )) = row
        else {
            return Ok(None);
        };
        let project_uuid = uuid::Uuid::from_slice(&project)
            .map_err(|_| ProjectCatalogError::CorruptMutationTicket)?;
        let ticket = ProjectMutationTicket {
            action_id,
            ticket_sha256: mutation_digest_from_blob(&ticket_sha)?,
            project_id: ProjectId::from_uuid(project_uuid),
            path,
            prior_snapshot_sha256: mutation_digest_from_blob(&prior_snapshot)?,
            prior_workspace_revision: mutation_digest_from_blob(&prior_revision)?,
            prior_path_sha256: prior_path
                .as_deref()
                .map(mutation_digest_from_blob)
                .transpose()?,
            prior_path_bytes: prior_bytes
                .map(|value| {
                    u64::try_from(value).map_err(|_| ProjectCatalogError::CorruptMutationTicket)
                })
                .transpose()?,
            status: mutation_status(&status)?,
            prepared_at,
        };
        if ticket.project_id != self.project_id {
            return Err(ProjectCatalogError::WrongProjectMutation);
        }
        Ok(Some(ticket))
    }

    fn explicit_candidate_paths(&self) -> Result<BTreeSet<String>, ProjectCatalogError> {
        let mut statement = self.connection.prepare(
            "SELECT DISTINCT path FROM project_mutation_tickets
             WHERE project_id = ?1
               AND workspace_mutated = 1
               AND status IN ('published_pending_refresh', 'refreshed')
             ORDER BY path",
        )?;
        let rows = statement.query_map([self.project_id.as_bytes().as_slice()], |row| {
            row.get::<_, String>(0)
        })?;
        let mut paths = rows.collect::<Result<BTreeSet<_>, _>>()?;
        let mut statement = self.connection.prepare(
            "SELECT path FROM project_source_provenance
             WHERE project_id = ?1 ORDER BY path",
        )?;
        let rows = statement.query_map([self.project_id.as_bytes().as_slice()], |row| {
            row.get::<_, String>(0)
        })?;
        for path in rows {
            let path = path?;
            validate_mutation_path(&path)?;
            paths.insert(path);
        }
        Ok(paths)
    }

    fn load_mutation_receipt(
        &self,
        action_id: ActionId,
    ) -> Result<ProjectMutationReceipt, ProjectCatalogError> {
        let json: Option<String> = self.connection.query_row(
            "SELECT receipt_json FROM project_mutation_tickets WHERE action_id = ?1",
            [action_id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        let json = json.ok_or(ProjectCatalogError::CorruptMutationTicket)?;
        let receipt: ProjectMutationReceipt = serde_json::from_str(&json)?;
        if receipt.ticket.action_id != action_id || receipt.ticket.project_id != self.project_id {
            return Err(ProjectCatalogError::CorruptMutationTicket);
        }
        Ok(receipt)
    }

    fn mark_mutation_pending(
        &mut self,
        ticket: &ProjectMutationTicket,
        occurred_at: &str,
    ) -> Result<(), ProjectCatalogError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "UPDATE project_mutation_tickets SET
                status = 'published_pending_refresh', workspace_mutated = 1,
                context_current = 0, updated_at = ?2
             WHERE action_id = ?1 AND status = 'prepared'",
            params![ticket.action_id.as_bytes().as_slice(), occurred_at],
        )?;
        append_mutation_event(
            &transaction,
            ticket.action_id,
            ticket.status,
            ticket,
            occurred_at,
        )?;
        transaction.commit()?;
        Ok(())
    }

    fn finish_mutation(
        &mut self,
        receipt: &ProjectMutationReceipt,
        occurred_at: &str,
    ) -> Result<(), ProjectCatalogError> {
        let receipt_json = serde_json::to_string(receipt)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "UPDATE project_mutation_tickets SET
                status = ?2, workspace_mutated = ?3, context_current = ?4,
                receipt_json = ?5, updated_at = ?6
             WHERE action_id = ?1",
            params![
                receipt.ticket.action_id.as_bytes().as_slice(),
                mutation_status_text(receipt.ticket.status),
                i64::from(receipt.workspace_mutated),
                i64::from(receipt.project_context_current),
                receipt_json,
                occurred_at,
            ],
        )?;
        transaction.execute(
            "UPDATE project_heads SET context_current = ?2, updated_at = ?3
             WHERE project_id = ?1",
            params![
                self.project_id.as_bytes().as_slice(),
                i64::from(receipt.project_context_current),
                occurred_at,
            ],
        )?;
        append_mutation_event(
            &transaction,
            receipt.ticket.action_id,
            receipt.ticket.status,
            receipt,
            occurred_at,
        )?;
        transaction.commit()?;
        Ok(())
    }

    fn persist_pending_receipt(
        &mut self,
        receipt: &ProjectMutationReceipt,
        occurred_at: &str,
    ) -> Result<(), ProjectCatalogError> {
        let receipt_json = serde_json::to_string(receipt)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "UPDATE project_mutation_tickets SET receipt_json = ?2, updated_at = ?3
             WHERE action_id = ?1 AND status = 'published_pending_refresh'",
            params![
                receipt.ticket.action_id.as_bytes().as_slice(),
                receipt_json,
                occurred_at,
            ],
        )?;
        append_mutation_event(
            &transaction,
            receipt.ticket.action_id,
            receipt.ticket.status,
            receipt,
            occurred_at,
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn current_snapshot(&self) -> Result<Option<ProjectSnapshot>, ProjectCatalogError> {
        self.load_head_snapshot(true)
    }

    /// Load one immutable historical snapshot by its content identity.
    pub fn snapshot(
        &self,
        snapshot_sha256: Sha256Digest,
    ) -> Result<ProjectSnapshot, ProjectCatalogError> {
        let (json, expected_json_sha): (String, Vec<u8>) = self
            .connection
            .query_row(
                "SELECT snapshot_json, snapshot_json_sha256
                 FROM project_snapshots
                 WHERE snapshot_sha256 = ?1 AND project_id = ?2",
                params![
                    snapshot_sha256.as_bytes().as_slice(),
                    self.project_id.as_bytes().as_slice(),
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(ProjectCatalogError::MissingSnapshot)?;
        if Sha256Digest::hash(json.as_bytes()).as_bytes().as_slice() != expected_json_sha {
            return Err(ProjectCatalogError::CorruptSnapshot);
        }
        let snapshot: ProjectSnapshot = serde_json::from_str(&json)?;
        if snapshot.project_id != self.project_id
            || snapshot.snapshot_sha256 != snapshot_sha256
            || !snapshot_identity_matches(&snapshot)
                .map_err(|error| ProjectCatalogError::Parse(error.to_string()))?
        {
            return Err(ProjectCatalogError::CorruptSnapshot);
        }
        Ok(snapshot)
    }

    /// Compare a retained checkpoint snapshot with the current verified head.
    pub fn changes_since(
        &self,
        previous_snapshot_sha256: Sha256Digest,
    ) -> Result<ProjectSnapshotDelta, ProjectCatalogError> {
        let previous = self.snapshot(previous_snapshot_sha256)?;
        let current = self
            .current_snapshot()?
            .ok_or(ProjectCatalogError::MissingSnapshot)?;
        let old = previous
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.content_sha256))
            .collect::<BTreeMap<_, _>>();
        let new = current
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.content_sha256))
            .collect::<BTreeMap<_, _>>();
        let created_paths = new
            .keys()
            .filter(|path| !old.contains_key(**path))
            .map(|path| (*path).to_owned())
            .collect::<Vec<_>>();
        let changed_paths = new
            .iter()
            .filter(|(path, digest)| old.get(**path).is_some_and(|old| old != *digest))
            .map(|(path, _)| (*path).to_owned())
            .collect::<Vec<_>>();
        let deleted_paths = old
            .keys()
            .filter(|path| !new.contains_key(**path))
            .map(|path| (*path).to_owned())
            .collect::<Vec<_>>();
        let unchanged = created_paths.is_empty()
            && changed_paths.is_empty()
            && deleted_paths.is_empty()
            && previous.workspace_revision == current.workspace_revision;
        Ok(ProjectSnapshotDelta {
            previous_snapshot_sha256,
            current_snapshot_sha256: current.snapshot_sha256,
            previous_workspace_revision: previous.workspace_revision,
            current_workspace_revision: current.workspace_revision,
            created_paths,
            changed_paths,
            deleted_paths,
            unchanged,
        })
    }

    fn load_head_snapshot(
        &self,
        require_current: bool,
    ) -> Result<Option<ProjectSnapshot>, ProjectCatalogError> {
        Ok(self
            .load_head_snapshot_read(require_current)?
            .map(|read| read.snapshot.as_ref().clone()))
    }

    fn load_head_snapshot_read(
        &self,
        require_current: bool,
    ) -> Result<Option<SnapshotRead>, ProjectCatalogError> {
        let Some((json, record_sha256)) = self.head_snapshot_bytes(require_current)? else {
            return Ok(None);
        };
        let snapshot = self.decode_verified_snapshot(&json, record_sha256)?;
        Ok(Some(SnapshotRead {
            snapshot,
            record_sha256,
        }))
    }

    fn head_snapshot_bytes(
        &self,
        require_current: bool,
    ) -> Result<Option<(String, Sha256Digest)>, ProjectCatalogError> {
        let row = self
            .connection
            .query_row(
                "SELECT s.snapshot_json, s.snapshot_json_sha256, h.context_current
                 FROM project_heads h
                 JOIN project_snapshots s ON s.snapshot_sha256 = h.snapshot_sha256
                 WHERE h.project_id = ?1",
                [self.project_id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((json, expected_json_sha, context_current)) = row else {
            return Ok(None);
        };
        if require_current && context_current != 1 {
            return Err(ProjectCatalogError::ContextStale);
        }
        let actual = Sha256Digest::hash(json.as_bytes());
        if expected_json_sha.as_slice() != actual.as_bytes() {
            return Err(ProjectCatalogError::CorruptSnapshot);
        }
        Ok(Some((json, actual)))
    }

    fn decode_verified_snapshot(
        &self,
        json: &str,
        record_sha256: Sha256Digest,
    ) -> Result<Arc<ProjectSnapshot>, ProjectCatalogError> {
        if let Some(snapshot) = DECODED_SNAPSHOTS.with(|cache| {
            let mut cache=cache.borrow_mut();
            let index=cache.iter().position(|(sha,_,snapshot)|*sha==record_sha256 && snapshot.project_id==self.project_id)?;
            let entry=cache.remove(index)?;let snapshot=Arc::clone(&entry.2);
            cache.push_back(entry);Some(snapshot)
        }) {
            return Ok(snapshot);
        }
        let snapshot: ProjectSnapshot = serde_json::from_str(json)?;
        if snapshot.project_id != self.project_id {
            return Err(ProjectCatalogError::WrongProjectSnapshot);
        }
        if !snapshot_identity_matches(&snapshot)
            .map_err(|error| ProjectCatalogError::Parse(error.to_string()))?
        {
            return Err(ProjectCatalogError::CorruptSnapshot);
        }
        let snapshot=Arc::new(snapshot);
        if json.len()<=SNAPSHOT_CACHE_JSON_BYTES {
            DECODED_SNAPSHOTS.with(|cache| {
                let mut cache=cache.borrow_mut();
                while cache.len()>=SNAPSHOT_CACHE_ENTRIES || cache.iter().map(|(_,bytes,_)|*bytes).sum::<usize>()+json.len()>SNAPSHOT_CACHE_JSON_BYTES {
                    cache.pop_front();
                }
                cache.push_back((record_sha256,json.len(),Arc::clone(&snapshot)));
            });
        }
        Ok(snapshot)
    }

    pub fn require_snapshot(
        &self,
        expected_revision: Sha256Digest,
    ) -> Result<ProjectSnapshot, ProjectCatalogError> {
        Ok(self.require_snapshot_read(expected_revision)?.snapshot.as_ref().clone())
    }

    pub(crate) fn require_snapshot_read(
        &self,
        expected_revision: Sha256Digest,
    ) -> Result<SnapshotRead, ProjectCatalogError> {
        let read = self
            .load_head_snapshot_read(true)?
            .ok_or(ProjectCatalogError::MissingSnapshot)?;
        if read.snapshot.workspace_revision != expected_revision {
            return Err(ProjectCatalogError::RevisionMismatch {
                expected: expected_revision,
                actual: read.snapshot.workspace_revision,
            });
        }
        self.verify_source_revision(expected_revision)?;
        Ok(read)
    }

    pub(crate) fn verify_snapshot_read(
        &self,
        read: &SnapshotRead,
        expected_revision: Sha256Digest,
    ) -> Result<(), ProjectCatalogError> {
        if read.snapshot.project_id != self.project_id {
            return Err(ProjectCatalogError::WrongProjectSnapshot);
        }
        if read.snapshot.workspace_revision != expected_revision {
            return Err(ProjectCatalogError::RevisionMismatch {
                expected: expected_revision,
                actual: read.snapshot.workspace_revision,
            });
        }
        let (json, current_sha256) = self
            .head_snapshot_bytes(true)?
            .ok_or(ProjectCatalogError::MissingSnapshot)?;
        // Identical checksummed bytes already passed decoding and semantic
        // identity validation at the beginning of this same request. A changed
        // record still takes the complete existing validation path.
        if current_sha256 != read.record_sha256 {
            let current = self.decode_verified_snapshot(&json, current_sha256)?;
            if current.workspace_revision != expected_revision {
                return Err(ProjectCatalogError::RevisionMismatch {
                    expected: expected_revision,
                    actual: current.workspace_revision,
                });
            }
        }
        self.verify_source_revision(expected_revision)
    }

    fn verify_source_revision(
        &self,
        expected_revision: Sha256Digest,
    ) -> Result<(), ProjectCatalogError> {
        let explicit_paths = self.explicit_candidate_paths()?;
        self.source
            .verify_revision_with_explicit_paths(expected_revision, &explicit_paths)?;
        Ok(())
    }

    pub fn read_verified_text(
        &self,
        path: &str,
        expected_sha256: Sha256Digest,
    ) -> Result<String, ProjectCatalogError> {
        Ok(self.source.read_verified_text(
            path,
            expected_sha256,
            self.limits.max_text_file_bytes,
        )?)
    }

    /// Stream one file from a previously verified snapshot into an isolated
    /// candidate. Callers retain the snapshot revision and recheck it after a
    /// complete multi-file materialization.
    pub fn copy_verified_file_to(
        &self,
        file: &ProjectFile,
        output: &mut dyn Write,
    ) -> Result<ProjectFileMaterializationReceipt, ProjectCatalogError> {
        let maximum = match file.readability {
            FileReadability::Text => self.limits.max_text_file_bytes,
            FileReadability::OpaqueMetadata => self.limits.max_opaque_file_bytes,
        };
        Ok(self.source.copy_verified_file_to(file, maximum, output)?)
    }

    pub(crate) fn lexical_candidates(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<LexicalCandidate>, ProjectCatalogError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let Some(expression) = fts_expression(query) else {
            return Ok(Vec::new());
        };
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut statement = self.connection.prepare(
            "SELECT path, CAST(round(bm25(project_text_fts) * 1000000.0) AS INTEGER)
             FROM project_text_fts
             WHERE project_text_fts MATCH ?1 AND project_id = ?2
             ORDER BY bm25(project_text_fts), path
             LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![expression, self.project_id.to_string(), limit],
            |row| {
                Ok(LexicalCandidate {
                    path: row.get(0)?,
                    rank_millionths: row.get(1)?,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub(crate) fn exact_text_candidates(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ExactTextCandidate>, ProjectCatalogError> {
        if query.trim().is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        // The locator consumer expects UTF-8 bytes, while instr on TEXT counts
        // characters. BLOB operands preserve the existing ASCII case folding.
        let mut statement = self.connection.prepare(
            "SELECT path, instr(CAST(lower(content) AS BLOB), CAST(lower(?1) AS BLOB)) - 1
             FROM current_project_text
             WHERE project_id = ?2 AND instr(lower(content), lower(?1)) > 0
             ORDER BY path LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![query, self.project_id.as_bytes().as_slice(), limit],
            |row| {
                let first_byte: i64 = row.get(1)?;
                Ok(ExactTextCandidate {
                    path: row.get(0)?,
                    first_byte: usize::try_from(first_byte).unwrap_or(usize::MAX),
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub(crate) fn store_context_pack(
        &self,
        pack_sha256: Sha256Digest,
        workspace_revision: Sha256Digest,
        pack_json: &str,
        created_at: &str,
    ) -> Result<(), ProjectCatalogError> {
        if created_at.is_empty() {
            return Err(ProjectCatalogError::InvalidTimestamp);
        }
        let json_sha256 = Sha256Digest::hash(pack_json.as_bytes());
        let inserted = self.connection.execute(
            "INSERT OR IGNORE INTO project_context_packs(
                pack_sha256, project_id, workspace_revision, pack_json,
                pack_json_sha256, created_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                pack_sha256.as_bytes().as_slice(),
                self.project_id.as_bytes().as_slice(),
                workspace_revision.as_bytes().as_slice(),
                pack_json,
                json_sha256.as_bytes().as_slice(),
                created_at,
            ],
        )?;
        if inserted == 0 {
            let retained: Vec<u8> = self.connection.query_row(
                "SELECT pack_json_sha256 FROM project_context_packs WHERE pack_sha256 = ?1",
                [pack_sha256.as_bytes().as_slice()],
                |row| row.get(0),
            )?;
            if retained.as_slice() != json_sha256.as_bytes() {
                return Err(ProjectCatalogError::ContextPackIdentityCollision);
            }
        }
        Ok(())
    }

    /// Return exact paths selected by earlier context packs for the same
    /// revision and query. This is derived, task-advisory novelty state: source
    /// and snapshots remain canonical, and corrupt retained packs still fail
    /// closed through their normal identity checks.
    pub(crate) fn context_paths_for_query(
        &self,
        workspace_revision: Sha256Digest,
        query: &str,
        maximum_packs: usize,
    ) -> Result<(usize, std::collections::BTreeSet<String>), ProjectCatalogError> {
        if query.trim().is_empty() || maximum_packs == 0 {
            return Ok((0, std::collections::BTreeSet::new()));
        }
        let limit = i64::try_from(maximum_packs).unwrap_or(i64::MAX);
        let mut statement = self.connection.prepare(
            "SELECT pack_json
             FROM project_context_packs
             WHERE project_id = ?1 AND workspace_revision = ?2
             ORDER BY created_at DESC, pack_sha256 DESC LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![
                self.project_id.as_bytes().as_slice(),
                workspace_revision.as_bytes().as_slice(),
                limit,
            ],
            |row| row.get::<_, String>(0),
        )?;
        let mut count = 0usize;
        let mut paths = std::collections::BTreeSet::new();
        for row in rows {
            let json = row?;
            let pack: crate::ContextPack = serde_json::from_str(&json)?;
            if pack.query != query
                || !context_pack_identity_matches(&pack)
                    .map_err(|error| ProjectCatalogError::Parse(error.to_string()))?
            {
                continue;
            }
            count = count.saturating_add(1);
            paths.extend(pack.receipt.selected_paths);
        }
        Ok((count, paths))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_scip_bundle(
        &self,
        payload_sha256: Sha256Digest,
        workspace_revision: Sha256Digest,
        producer: &str,
        producer_version: &str,
        normalized_json: &str,
        installed_at: &str,
    ) -> Result<Sha256Digest, ProjectCatalogError> {
        if installed_at.is_empty() {
            return Err(ProjectCatalogError::InvalidTimestamp);
        }
        let normalized_sha256 = Sha256Digest::hash(normalized_json.as_bytes());
        let inserted = self.connection.execute(
            "INSERT OR IGNORE INTO project_scip_bundles(
                payload_sha256, project_id, workspace_revision, producer,
                producer_version, normalized_json, normalized_sha256, installed_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                payload_sha256.as_bytes().as_slice(),
                self.project_id.as_bytes().as_slice(),
                workspace_revision.as_bytes().as_slice(),
                producer,
                producer_version,
                normalized_json,
                normalized_sha256.as_bytes().as_slice(),
                installed_at,
            ],
        )?;
        if inserted == 0 {
            let retained: Vec<u8> = self.connection.query_row(
                "SELECT normalized_sha256 FROM project_scip_bundles WHERE payload_sha256 = ?1",
                [payload_sha256.as_bytes().as_slice()],
                |row| row.get(0),
            )?;
            if retained.as_slice() != normalized_sha256.as_bytes() {
                return Err(ProjectCatalogError::ScipIdentityCollision);
            }
        }
        Ok(normalized_sha256)
    }

    pub(crate) fn current_scip_bundle(
        &self,
        workspace_revision: Sha256Digest,
    ) -> Result<Option<StoredScipBundle>, ProjectCatalogError> {
        let row = self
            .connection
            .query_row(
                "SELECT payload_sha256, workspace_revision, producer, producer_version,
                    normalized_json, normalized_sha256
             FROM project_scip_bundles
             WHERE project_id = ?1 AND workspace_revision = ?2
             ORDER BY installed_at DESC, payload_sha256 DESC LIMIT 1",
                params![
                    self.project_id.as_bytes().as_slice(),
                    workspace_revision.as_bytes().as_slice(),
                ],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((payload, revision, producer, producer_version, json, normalized)) = row else {
            return Ok(None);
        };
        let payload_sha256 = digest_from_blob(&payload)?;
        let stored_revision = digest_from_blob(&revision)?;
        let normalized_sha256 = digest_from_blob(&normalized)?;
        if stored_revision != workspace_revision
            || Sha256Digest::hash(json.as_bytes()) != normalized_sha256
        {
            return Err(ProjectCatalogError::CorruptScipBundle);
        }
        Ok(Some(StoredScipBundle {
            payload_sha256,
            workspace_revision: stored_revision,
            producer,
            producer_version,
            normalized_json: json,
            normalized_sha256,
        }))
    }

    pub(crate) fn has_stale_scip_bundle(
        &self,
        workspace_revision: Sha256Digest,
    ) -> Result<bool, ProjectCatalogError> {
        self.connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM project_scip_bundles
                    WHERE project_id = ?1 AND workspace_revision != ?2
                 )",
                params![
                    self.project_id.as_bytes().as_slice(),
                    workspace_revision.as_bytes().as_slice(),
                ],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    #[allow(clippy::too_many_lines)]
    pub fn integrity_check(&self) -> Result<(), ProjectCatalogError> {
        let integrity: String = self
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            return Err(ProjectCatalogError::Integrity(integrity));
        }
        let foreign_key_failures: i64 = self.connection.query_row(
            "SELECT count(*) FROM pragma_foreign_key_check",
            [],
            |row| row.get(0),
        )?;
        if foreign_key_failures != 0 {
            return Err(ProjectCatalogError::ForeignKeyFailures(
                foreign_key_failures,
            ));
        }
        verify_snapshot_rows(&self.connection)?;
        verify_context_pack_rows(&self.connection)?;
        verify_scip_rows(&self.connection)?;
        verify_mutation_rows(&self.connection)?;
        verify_lexical_projection(&self.connection)?;
        Ok(())
    }

    pub fn rebuild_lexical_index(&self) -> Result<(), ProjectCatalogError> {
        let transaction = self.connection.unchecked_transaction()?;
        transaction.execute(
            "DELETE FROM project_text_fts WHERE project_id = ?1",
            [self.project_id.to_string()],
        )?;
        {
            let mut statement = transaction.prepare(
                "SELECT path, content FROM current_project_text
                 WHERE project_id = ?1 ORDER BY path",
            )?;
            let rows = statement.query_map([self.project_id.as_bytes().as_slice()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (path, content) = row?;
                transaction.execute(
                    "INSERT INTO project_text_fts(project_id, path, content) VALUES(?1, ?2, ?3)",
                    params![self.project_id.to_string(), path, content],
                )?;
            }
        }
        transaction.commit()?;
        Ok(())
    }
}

fn verify_snapshot_rows(connection: &Connection) -> Result<(), ProjectCatalogError> {
    let mut statement = connection.prepare(
        "SELECT snapshot_sha256, project_id, workspace_revision,
                snapshot_json, snapshot_json_sha256
         FROM project_snapshots ORDER BY snapshot_sha256",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, Vec<u8>>(4)?,
        ))
    })?;
    for row in rows {
        let (snapshot_sha, project, revision, json, expected_json_sha) = row?;
        if Sha256Digest::hash(json.as_bytes()).as_bytes().as_slice() != expected_json_sha {
            return Err(ProjectCatalogError::CorruptSnapshot);
        }
        let snapshot: ProjectSnapshot = serde_json::from_str(&json)?;
        if snapshot.snapshot_sha256 != mutation_digest_from_blob(&snapshot_sha)?
            || snapshot.workspace_revision != mutation_digest_from_blob(&revision)?
            || snapshot.project_id.as_bytes().as_slice() != project
            || !snapshot_identity_matches(&snapshot)
                .map_err(|error| ProjectCatalogError::Parse(error.to_string()))?
        {
            return Err(ProjectCatalogError::CorruptSnapshot);
        }
    }
    Ok(())
}

fn validate_existing_snapshot_reuse(
    existing_json: &str,
    expected_json_sha256: &[u8],
    candidate: &ProjectSnapshot,
) -> Result<(), ProjectCatalogError> {
    if Sha256Digest::hash(existing_json.as_bytes())
        .as_bytes()
        .as_slice()
        != expected_json_sha256
    {
        return Err(ProjectCatalogError::CorruptSnapshot);
    }
    let existing: ProjectSnapshot = serde_json::from_str(existing_json)?;
    if existing.project_id != candidate.project_id
        || existing.snapshot_sha256 != candidate.snapshot_sha256
        || !snapshot_identity_matches(&existing)
            .map_err(|error| ProjectCatalogError::Parse(error.to_string()))?
    {
        return Err(ProjectCatalogError::CorruptSnapshot);
    }
    if existing == *candidate {
        return Ok(());
    }

    // Snapshot identity is semantic and intentionally excludes first-seen
    // lineage metadata. Returning from A to an already retained A after an
    // intermediate B must therefore reuse A's canonical metadata instead of
    // treating the new predecessor and observation time as different bytes
    // for the same immutable identity.
    let mut canonical_candidate = candidate.clone();
    canonical_candidate.predecessor_sha256 = existing.predecessor_sha256;
    canonical_candidate
        .observed_at
        .clone_from(&existing.observed_at);
    if canonical_candidate == existing {
        Ok(())
    } else {
        Err(ProjectCatalogError::SnapshotIdentityCollision)
    }
}

fn verify_context_pack_rows(connection: &Connection) -> Result<(), ProjectCatalogError> {
    let mut statement = connection.prepare(
        "SELECT pack_sha256, workspace_revision, pack_json, pack_json_sha256
         FROM project_context_packs ORDER BY pack_sha256",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Vec<u8>>(3)?,
        ))
    })?;
    for row in rows {
        let (pack_sha, revision, json, expected_json_sha) = row?;
        if Sha256Digest::hash(json.as_bytes()).as_bytes().as_slice() != expected_json_sha {
            return Err(ProjectCatalogError::CorruptContextPack);
        }
        let pack: crate::ContextPack = serde_json::from_str(&json)?;
        if pack.pack_sha256 != mutation_digest_from_blob(&pack_sha)?
            || pack.workspace_revision != mutation_digest_from_blob(&revision)?
            || !context_pack_identity_matches(&pack)
                .map_err(|error| ProjectCatalogError::Parse(error.to_string()))?
        {
            return Err(ProjectCatalogError::CorruptContextPack);
        }
    }
    Ok(())
}

fn verify_scip_rows(connection: &Connection) -> Result<(), ProjectCatalogError> {
    let mut statement = connection.prepare(
        "SELECT payload_sha256, workspace_revision, producer, producer_version,
                normalized_json, normalized_sha256
         FROM project_scip_bundles ORDER BY payload_sha256",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Vec<u8>>(5)?,
        ))
    })?;
    for row in rows {
        let (payload, revision, producer, producer_version, json, expected_json_sha) = row?;
        if Sha256Digest::hash(json.as_bytes()).as_bytes().as_slice() != expected_json_sha {
            return Err(ProjectCatalogError::CorruptScipBundle);
        }
        let value: serde_json::Value = serde_json::from_str(&json)?;
        if value.get("payload_sha256").and_then(|value| value.as_str())
            != Some(mutation_digest_from_blob(&payload)?.to_hex().as_str())
            || value
                .get("workspace_revision")
                .and_then(|value| value.as_str())
                != Some(mutation_digest_from_blob(&revision)?.to_hex().as_str())
            || value.get("producer").and_then(|value| value.as_str()) != Some(producer.as_str())
            || value
                .get("producer_version")
                .and_then(|value| value.as_str())
                != Some(producer_version.as_str())
        {
            return Err(ProjectCatalogError::CorruptScipBundle);
        }
    }
    Ok(())
}

fn verify_mutation_rows(connection: &Connection) -> Result<(), ProjectCatalogError> {
    let mut statement = connection.prepare(
        "SELECT action_id, status, record_json, record_sha256
         FROM project_mutation_events ORDER BY event_seq",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Vec<u8>>(3)?,
        ))
    })?;
    for row in rows {
        let (action, status, json, expected_sha) = row?;
        if Sha256Digest::hash(json.as_bytes()).as_bytes().as_slice() != expected_sha {
            return Err(ProjectCatalogError::CorruptMutationEvent);
        }
        let value: serde_json::Value = serde_json::from_str(&json)?;
        let action_text = value
            .get("action_id")
            .or_else(|| {
                value
                    .get("ticket")
                    .and_then(|ticket| ticket.get("action_id"))
            })
            .and_then(|value| value.as_str())
            .ok_or(ProjectCatalogError::CorruptMutationEvent)?;
        let event_uuid = uuid::Uuid::from_slice(&action)
            .map_err(|_| ProjectCatalogError::CorruptMutationEvent)?;
        if action_text != event_uuid.to_string()
            || value
                .get("status")
                .or_else(|| value.get("ticket").and_then(|ticket| ticket.get("status")))
                .and_then(|value| value.as_str())
                != Some(status.as_str())
        {
            return Err(ProjectCatalogError::CorruptMutationEvent);
        }
    }

    let inconsistent_pending: i64 = connection.query_row(
        "SELECT count(*)
         FROM project_mutation_tickets t
         JOIN project_heads h ON h.project_id = t.project_id
         WHERE t.status IN ('prepared', 'published_pending_refresh')
           AND h.context_current != 0",
        [],
        |row| row.get(0),
    )?;
    if inconsistent_pending != 0 {
        return Err(ProjectCatalogError::CorruptMutationTicket);
    }
    let mut statement = connection.prepare(
        "SELECT action_id, status, receipt_json
         FROM project_mutation_tickets ORDER BY action_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    for row in rows {
        let (action, status, receipt_json) = row?;
        let final_status = matches!(status.as_str(), "refreshed" | "canceled");
        if final_status && receipt_json.is_none() {
            return Err(ProjectCatalogError::CorruptMutationTicket);
        }
        if let Some(json) = receipt_json {
            let receipt: ProjectMutationReceipt = serde_json::from_str(&json)?;
            if receipt.ticket.action_id.as_bytes().as_slice() != action
                || mutation_status_text(receipt.ticket.status) != status
            {
                return Err(ProjectCatalogError::CorruptMutationTicket);
            }
        }
    }
    Ok(())
}

fn verify_lexical_projection(connection: &Connection) -> Result<(), ProjectCatalogError> {
    let canonical = {
        let mut statement = connection.prepare(
            "SELECT project_id, path, content
             FROM current_project_text ORDER BY project_id, path",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    let derived = {
        let mut statement = connection.prepare(
            "SELECT project_id, path, content
             FROM project_text_fts ORDER BY project_id, path",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    if canonical.len() != derived.len() {
        return Err(ProjectCatalogError::LexicalProjectionMismatch);
    }
    for ((project, path, content), (derived_project, derived_path, derived_content)) in
        canonical.iter().zip(&derived)
    {
        let project = uuid::Uuid::from_slice(project)
            .map_err(|_| ProjectCatalogError::LexicalProjectionMismatch)?;
        if project.to_string() != *derived_project
            || path != derived_path
            || content != derived_content
        {
            return Err(ProjectCatalogError::LexicalProjectionMismatch);
        }
    }
    Ok(())
}

/// Repair only changed/missing text and FTS rows. Unchanged text stays in place;
/// its revision label still follows the complete newly verified workspace.
fn synchronize_text_projection(
    tx:&Transaction<'_>, project:ProjectId, revision:Sha256Digest, scan:&ProjectScan,
)->Result<(),ProjectCatalogError> {
    let canonical={
        let mut statement=tx.prepare("SELECT path,workspace_revision,source_sha256,content FROM current_project_text WHERE project_id=?1")?;
        let rows=statement.query_map([project.as_bytes().as_slice()],|r|Ok((r.get::<_,String>(0)?,(r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,String>(3)?))))?;
        rows.collect::<Result<BTreeMap<_,_>,_>>()?
    };
    let mut derived=BTreeMap::<String,Vec<String>>::new();
    {
        let mut statement=tx.prepare("SELECT path,content FROM project_text_fts WHERE project_id=?1")?;
        let rows=statement.query_map([project.to_string()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
        for row in rows {let (path,text)=row?;derived.entry(path).or_default().push(text);}
    }
    let files=scan.files.iter().map(|f|(f.path.as_str(),f)).collect::<BTreeMap<_,_>>();
    let paths=canonical.keys().chain(derived.keys()).chain(scan.texts.keys()).collect::<BTreeSet<_>>();
    for path in paths {
        let wanted=scan.texts.get(path);
        let old=canonical.get(path);
        let indexed=derived.get(path);
        if let Some(text)=wanted {
            let file=files.get(path.as_str()).ok_or(ProjectCatalogError::CorruptSnapshot)?;
            if old.is_some_and(|(_,sha,content)|sha.as_slice()==file.content_sha256.as_bytes() && content==text) {
                if old.is_some_and(|(old_revision,_,_)|old_revision.as_slice()!=revision.as_bytes()) {
                    tx.execute("UPDATE current_project_text SET workspace_revision=?3 WHERE project_id=?1 AND path=?2",params![project.as_bytes().as_slice(),path,revision.as_bytes().as_slice()])?;
                }
            } else {
                if old.is_some() {tx.execute("DELETE FROM current_project_text WHERE project_id=?1 AND path=?2",params![project.as_bytes().as_slice(),path])?;}
                tx.execute("INSERT INTO current_project_text(project_id,path,workspace_revision,source_sha256,content) VALUES(?1,?2,?3,?4,?5)",params![project.as_bytes().as_slice(),path,revision.as_bytes().as_slice(),file.content_sha256.as_bytes().as_slice(),text])?;
            }
            if !indexed.is_some_and(|rows|rows.len()==1 && rows[0]==*text) {
                if indexed.is_some() {tx.execute("DELETE FROM project_text_fts WHERE project_id=?1 AND path=?2",params![project.to_string(),path])?;}
                tx.execute("INSERT INTO project_text_fts(project_id,path,content) VALUES(?1,?2,?3)",params![project.to_string(),path,text])?;
            }
        } else {
            if old.is_some() {tx.execute("DELETE FROM current_project_text WHERE project_id=?1 AND path=?2",params![project.as_bytes().as_slice(),path])?;}
            if indexed.is_some() {tx.execute("DELETE FROM project_text_fts WHERE project_id=?1 AND path=?2",params![project.to_string(),path])?;}
        }
    }
    Ok(())
}

fn verified_text_projection_matches(
    transaction: &Transaction<'_>,
    project_id: ProjectId,
    workspace_revision: Sha256Digest,
    scan: &ProjectScan,
) -> Result<bool, ProjectCatalogError> {
    let canonical = {
        let mut statement = transaction.prepare(
            "SELECT path, workspace_revision, source_sha256, content
             FROM current_project_text WHERE project_id = ?1 ORDER BY path",
        )?;
        let rows = statement.query_map([project_id.as_bytes().as_slice()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    if canonical.len() != scan.texts.len() {
        return Ok(false);
    }
    let files_by_path = scan
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    for ((path, revision, source_sha256, content), (expected_path, expected_content)) in
        canonical.iter().zip(&scan.texts)
    {
        let Some(file) = files_by_path.get(expected_path.as_str()) else {
            return Ok(false);
        };
        if path != expected_path
            || revision.as_slice() != workspace_revision.as_bytes()
            || source_sha256.as_slice() != file.content_sha256.as_bytes()
            || content != expected_content
        {
            return Ok(false);
        }
    }

    let derived = {
        let mut statement = transaction.prepare(
            "SELECT path, content FROM project_text_fts
             WHERE project_id = ?1 ORDER BY path",
        )?;
        let rows = statement.query_map([project_id.to_string()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    if derived.len() != scan.texts.len() {
        return Ok(false);
    }
    Ok(derived.iter().zip(&scan.texts).all(
        |((path, content), (expected_path, expected_content))| {
            path == expected_path && content == expected_content
        },
    ))
}

fn append_mutation_event(
    transaction: &Transaction<'_>,
    action_id: ActionId,
    status: ProjectMutationStatus,
    record: &impl Serialize,
    occurred_at: &str,
) -> Result<(), ProjectCatalogError> {
    let record_json = serde_json::to_string(record)?;
    let record_sha256 = Sha256Digest::hash(record_json.as_bytes());
    transaction.execute(
        "INSERT INTO project_mutation_events(
            action_id, status, record_json, record_sha256, occurred_at
         ) VALUES(?1, ?2, ?3, ?4, ?5)",
        params![
            action_id.as_bytes().as_slice(),
            mutation_status_text(status),
            record_json,
            record_sha256.as_bytes().as_slice(),
            occurred_at,
        ],
    )?;
    Ok(())
}

fn validate_mutation_path(path: &str) -> Result<(), ProjectCatalogError> {
    if path.is_empty()
        || path.len() > 4_096
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.as_bytes().contains(&0)
        || Path::new(path)
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(ProjectCatalogError::UnsafeMutationPath(path.into()));
    }
    Ok(())
}

fn mutation_status(value: &str) -> Result<ProjectMutationStatus, ProjectCatalogError> {
    match value {
        "prepared" => Ok(ProjectMutationStatus::Prepared),
        "published_pending_refresh" => Ok(ProjectMutationStatus::PublishedPendingRefresh),
        "refreshed" => Ok(ProjectMutationStatus::Refreshed),
        "canceled" => Ok(ProjectMutationStatus::Canceled),
        _ => Err(ProjectCatalogError::CorruptMutationTicket),
    }
}

const fn mutation_status_text(status: ProjectMutationStatus) -> &'static str {
    match status {
        ProjectMutationStatus::Prepared => "prepared",
        ProjectMutationStatus::PublishedPendingRefresh => "published_pending_refresh",
        ProjectMutationStatus::Refreshed => "refreshed",
        ProjectMutationStatus::Canceled => "canceled",
    }
}

fn mutation_digest_from_blob(bytes: &[u8]) -> Result<Sha256Digest, ProjectCatalogError> {
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ProjectCatalogError::CorruptMutationTicket)?;
    Ok(Sha256Digest::from_bytes(array))
}

const fn refresh_error_category(error: &ProjectCatalogError) -> &'static str {
    match error {
        ProjectCatalogError::Io(_) | ProjectCatalogError::Source(_) => "source_refresh_failed",
        ProjectCatalogError::Sqlite(_) => "catalog_persistence_failed",
        ProjectCatalogError::Json(_) | ProjectCatalogError::Parse(_) => "derived_projection_failed",
        ProjectCatalogError::SymbolLimit { .. } | ProjectCatalogError::ReferenceLimit { .. } => {
            "project_resource_limit"
        }
        _ => "catalog_invariant_failed",
    }
}

fn map_parse_error(error: ProjectParseError, limits: ProjectIndexLimits) -> ProjectCatalogError {
    match error {
        ProjectParseError::SymbolLimit => ProjectCatalogError::SymbolLimit {
            maximum: limits.max_symbols,
            observed: limits.max_symbols.saturating_add(1),
        },
        ProjectParseError::ReferenceLimit => ProjectCatalogError::ReferenceLimit {
            maximum: limits.max_references,
            observed: limits.max_references.saturating_add(1),
        },
        other => ProjectCatalogError::Parse(other.to_string()),
    }
}

/// Preserve strict native private-state custody without changing ordinary
/// project catalog locations or any source-project file permissions. SQLite
/// holds its sidecars for the connection lifetime; each actual open protects
/// newly recreated siblings before exposing the connection to core operations.
#[cfg(windows)]
fn protect_private_catalog_files(state_path: &Path) -> Result<(), ProjectCatalogError> {
    use local_ai_host::{filesystem::{Root, file_state}, private_fs};
    use std::os::windows::fs::OpenOptionsExt;
    let parent = state_path.parent().ok_or_else(|| ProjectCatalogError::InvalidStatePath(state_path.to_owned()))?;
    let root = Root::open(parent)?;
    if !private_fs::is_owner_private(root.path())? {
        return Ok(());
    }
    let basename = state_path.file_name().and_then(|name|name.to_str())
        .ok_or_else(|| ProjectCatalogError::InvalidStatePath(state_path.to_owned()))?;
    for suffix in ["", "-wal", "-shm"] {
        let name = format!("{basename}{suffix}");
        let path = root.path().join(&name);
        let (checked, before) = match root.open_read(&name) {
            Ok(value) => value,
            Err(local_ai_host::filesystem::OpenError::Io(error))
                if !suffix.is_empty() && error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(std::io::Error::other(error).into()),
        };
        if before.links != 1 {
            return Err(ProjectCatalogError::UnsafeStateObject(path));
        }
        // Pin the checked identity against rename/delete while applying ACLs.
        // Recheck after opening without FILE_SHARE_DELETE, never bless a
        // replacement path, reparse point, or multi-link object.
        let pinned = fs::OpenOptions::new().read(true).share_mode(0x3).open(&path)?;
        let after = file_state(&pinned)?;
        if (before.device,before.inode,before.links) != (after.device,after.inode,after.links) {
            return Err(ProjectCatalogError::UnsafeStateObject(path));
        }
        private_fs::restrict(&path)?;
        if !private_fs::is_owner_private(&path)? {
            return Err(ProjectCatalogError::UnsafeStateObject(path));
        }
        drop((checked,pinned));
    }
    Ok(())
}

fn validate_state_path(path: &Path, root: &Path) -> Result<PathBuf, ProjectCatalogError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| ProjectCatalogError::InvalidStatePath(path.to_owned()))?;
    let parent = parent.canonicalize()?;
    let name = path
        .file_name()
        .ok_or_else(|| ProjectCatalogError::InvalidStatePath(path.to_owned()))?;
    let resolved = if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(ProjectCatalogError::UnsafeStateObject(path.to_owned()));
        }
        path.canonicalize()?
    } else {
        parent.join(name)
    };
    if resolved.starts_with(root) {
        return Err(ProjectCatalogError::StateInsideProject(resolved));
    }
    Ok(resolved)
}

fn fts_expression(query: &str) -> Option<String> {
    let terms = query
        .split(|character: char| !character.is_alphanumeric() && character != '_')
        .filter(|term| !term.is_empty())
        .take(32)
        .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
        .collect::<Vec<_>>();
    (!terms.is_empty()).then(|| terms.join(" OR "))
}

#[derive(Debug, Error)]
pub enum ProjectCatalogError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Source(#[from] ProjectSourceError),
    #[error("project structural extraction failed: {0}")]
    Parse(String),
    #[error("catalog timestamp must not be empty")]
    InvalidTimestamp,
    #[error("invalid controller Git observation: {0}")]
    InvalidGitObservation(&'static str),
    #[error("catalog state path is invalid: {0}")]
    InvalidStatePath(PathBuf),
    #[error("catalog state object is a link or non-file: {0}")]
    UnsafeStateObject(PathBuf),
    #[error("catalog state must be outside the authorized project root: {0}")]
    StateInsideProject(PathBuf),
    #[error("project mutation path is unsafe: {0}")]
    UnsafeMutationPath(String),
    #[error("controller source provenance names a missing or non-regular file: {0}")]
    MissingProvenanceSource(String),
    #[error("controller source provenance file size cannot be represented")]
    ProvenanceSourceTooLarge,
    #[error("catalog belongs to another application (application_id={0})")]
    WrongApplicationId(i64),
    #[error("unsupported project catalog schema {0}")]
    UnsupportedSchema(i64),
    #[error("project context is explicitly stale")]
    ContextStale,
    #[error("project has no current snapshot")]
    MissingSnapshot,
    #[error("catalog snapshot belongs to another project")]
    WrongProjectSnapshot,
    #[error("catalog snapshot bytes do not match their retained digest")]
    CorruptSnapshot,
    #[error("retained project context pack failed its identity checks")]
    CorruptContextPack,
    #[error("an immutable snapshot identity mapped to different bytes")]
    SnapshotIdentityCollision,
    #[error("an immutable context-pack identity mapped to different bytes")]
    ContextPackIdentityCollision,
    #[error("an immutable SCIP payload identity mapped to different normalized bytes")]
    ScipIdentityCollision,
    #[error("a retained SCIP bundle failed its digest or revision check")]
    CorruptScipBundle,
    #[error("project mutation action {0} was reused for a different exact ticket")]
    MutationActionConflict(ActionId),
    #[error("project mutation action {0} has no durable ticket")]
    UnknownMutation(ActionId),
    #[error("project mutation ticket or receipt is corrupt")]
    CorruptMutationTicket,
    #[error("append-only project mutation event failed its identity checks")]
    CorruptMutationEvent,
    #[error("project mutation ticket belongs to another project")]
    WrongProjectMutation,
    #[error("workspace revision mismatch: expected {expected}, actual {actual}")]
    RevisionMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("symbol limit exceeded: maximum {maximum}, observed {observed}")]
    SymbolLimit { maximum: usize, observed: usize },
    #[error("reference limit exceeded: maximum {maximum}, observed {observed}")]
    ReferenceLimit { maximum: usize, observed: usize },
    #[error("SQLite integrity check failed: {0}")]
    Integrity(String),
    #[error("SQLite foreign-key check found {0} failures")]
    ForeignKeyFailures(i64),
    #[error("derived FTS projection differs from canonical current project text")]
    LexicalProjectionMismatch,
}

fn digest_from_blob(bytes: &[u8]) -> Result<Sha256Digest, ProjectCatalogError> {
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ProjectCatalogError::CorruptScipBundle)?;
    Ok(Sha256Digest::from_bytes(array))
}
