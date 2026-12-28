use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{BufRead as _, BufReader, Write as _},
    path::{Path, PathBuf},
};

use local_ai_core::{
    ConversationId, OwnerId, ProfileId, ProjectId, Sha256Digest, WorkspaceGrantId,
};
use local_ai_host::{private_fs, filesystem::Root};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ProjectCatalog, ProjectCatalogError};

const WORKSPACE_GRANT_VERSION: u16 = 1;
const JOURNAL_FILE: &str = "workspace-grants.jsonl";
const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_GRANTS: usize = 10_000;
const MAX_BINDINGS_PER_GRANT: usize = 10_000;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceGrantStatus {
    Active,
    Revoked,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceGrantIndexState {
    NotIndexed,
    Indexing,
    Ready,
    Failed,
}

/// Exact owner-approved read-only directory root. Individual files use the
/// content-addressed attachment contract instead of a second file-ingest path.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGrantRegistration {
    pub grant_id: WorkspaceGrantId,
    pub owner_id: OwnerId,
    pub profile_id: ProfileId,
    pub project_id: ProjectId,
    pub name: String,
    pub root_path: PathBuf,
    pub registered_at: String,
}

/// Exact post-publication replacement for one previously approved directory
/// grant. The publication receipt is non-authorizing evidence; this operation
/// only carries forward the owner's existing project/conversation scope to the
/// new directory identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGrantReplacement {
    pub previous_grant_id: WorkspaceGrantId,
    pub replacement: WorkspaceGrantRegistration,
    pub publication_receipt_sha256: Sha256Digest,
    pub replaced_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGrantDefinition {
    pub version: u16,
    pub grant_id: WorkspaceGrantId,
    pub owner_id: OwnerId,
    pub profile_id: ProfileId,
    pub project_id: ProjectId,
    pub name: String,
    pub canonical_root: PathBuf,
    pub root_device: u64,
    pub root_inode: u64,
    pub read_only: bool,
    pub untrusted: bool,
    pub grants_capability: bool,
    pub registered_at: String,
    pub definition_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGrantIndexReceipt {
    pub project_id: ProjectId,
    pub snapshot_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub manifest_sha256: Sha256Digest,
    pub indexed_files: usize,
    pub indexed_text_bytes: u64,
    pub indexed_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGrantView {
    pub definition: WorkspaceGrantDefinition,
    pub status: WorkspaceGrantStatus,
    pub index_state: WorkspaceGrantIndexState,
    pub index_receipt: Option<WorkspaceGrantIndexReceipt>,
    pub failure_count: u32,
    pub last_failure_kind: Option<String>,
    pub attached_conversations: Vec<ConversationId>,
    pub inherited_conversations: Vec<ConversationId>,
    pub replaces: Option<WorkspaceGrantId>,
    pub replaced_by: Option<WorkspaceGrantId>,
    pub replacement_evidence_sha256: Option<Sha256Digest>,
    pub replacement_occurred_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGrantReplacementReceipt {
    pub previous: WorkspaceGrantView,
    pub replacement: WorkspaceGrantView,
    pub inherited_conversations: Vec<ConversationId>,
    pub publication_receipt_sha256: Sha256Digest,
    pub replaced_at: String,
}

/// Scope proof passed to a project tool executor. It conveys no capability;
/// the ordinary action grant still has to authorize `file.read` separately.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceReadAuthority {
    pub grant_id: WorkspaceGrantId,
    pub owner_id: OwnerId,
    pub profile_id: ProfileId,
    pub conversation_id: ConversationId,
    pub project_id: ProjectId,
    pub canonical_root: PathBuf,
    pub snapshot_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub read_only: bool,
    pub untrusted: bool,
    pub grants_capability: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
enum WorkspaceGrantEvent {
    Registered {
        definition: WorkspaceGrantDefinition,
    },
    IndexStarted {
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        occurred_at: String,
    },
    IndexReady {
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        receipt: WorkspaceGrantIndexReceipt,
    },
    IndexFailed {
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        failure_kind: String,
        occurred_at: String,
    },
    Attached {
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
        occurred_at: String,
    },
    Detached {
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
        occurred_at: String,
    },
    Revoked {
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        occurred_at: String,
    },
    Replaced {
        previous_grant_id: WorkspaceGrantId,
        definition: WorkspaceGrantDefinition,
        publication_receipt_sha256: Sha256Digest,
        occurred_at: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceGrantEventRecord {
    version: u16,
    sequence: u64,
    previous_record_sha256: Option<Sha256Digest>,
    event: WorkspaceGrantEvent,
    record_sha256: Sha256Digest,
}

#[derive(Serialize)]
struct WorkspaceGrantEventIdentity<'a> {
    version: u16,
    sequence: u64,
    previous_record_sha256: Option<Sha256Digest>,
    event: &'a WorkspaceGrantEvent,
}

#[derive(Serialize)]
struct WorkspaceGrantDefinitionIdentity<'a> {
    version: u16,
    grant_id: WorkspaceGrantId,
    owner_id: OwnerId,
    profile_id: ProfileId,
    project_id: ProjectId,
    name: &'a str,
    canonical_root: &'a Path,
    root_device: u64,
    root_inode: u64,
    read_only: bool,
    untrusted: bool,
    grants_capability: bool,
    registered_at: &'a str,
}

#[derive(Clone, Debug)]
struct GrantProjection {
    definition: WorkspaceGrantDefinition,
    status: WorkspaceGrantStatus,
    index_state: WorkspaceGrantIndexState,
    index_receipt: Option<WorkspaceGrantIndexReceipt>,
    failure_count: u32,
    last_failure_kind: Option<String>,
    attached_conversations: BTreeSet<ConversationId>,
    inherited_conversations: BTreeSet<ConversationId>,
    replaces: Option<WorkspaceGrantId>,
    replaced_by: Option<WorkspaceGrantId>,
    replacement_evidence_sha256: Option<Sha256Digest>,
    replacement_occurred_at: Option<String>,
}

type LoadedWorkspaceGrants = (
    BTreeMap<WorkspaceGrantId, GrantProjection>,
    u64,
    Option<Sha256Digest>,
);

pub struct WorkspaceGrantStore {
    state_dir: PathBuf,
    journal_path: PathBuf,
    forbidden_exact_roots: BTreeSet<PathBuf>,
    projections: BTreeMap<WorkspaceGrantId, GrantProjection>,
    records: u64,
    last_record_sha256: Option<Sha256Digest>,
}

impl WorkspaceGrantStore {
    pub fn open(
        state_dir: impl AsRef<Path>,
        forbidden_exact_roots: &[PathBuf],
    ) -> Result<Self, WorkspaceGrantError> {
        let state_dir = prepare_state_directory(state_dir.as_ref())?;
        let journal_path = state_dir.join(JOURNAL_FILE);
        validate_journal_object(&journal_path)?;
        let mut forbidden = BTreeSet::new();
        forbidden.insert(PathBuf::from("/"));
        for root in forbidden_exact_roots {
            forbidden.insert(root.canonicalize()?);
        }
        let (projections, records, last_record_sha256) = load_journal(&journal_path)?;
        Ok(Self {
            state_dir,
            journal_path,
            forbidden_exact_roots: forbidden,
            projections,
            records,
            last_record_sha256,
        })
    }

    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    #[allow(clippy::needless_pass_by_value)] // Preserve the existing owned request API.
    pub fn register(
        &mut self,
        registration: WorkspaceGrantRegistration,
    ) -> Result<WorkspaceGrantView, WorkspaceGrantError> {
        let definition = self.definition_for_registration(&registration)?;
        if let Some(existing) = self.projections.get(&definition.grant_id) {
            if existing.definition == definition {
                return Ok(view(existing));
            }
            return Err(WorkspaceGrantError::GrantIdentityConflict(
                definition.grant_id,
            ));
        }
        if self.projections.len() >= MAX_GRANTS {
            return Err(WorkspaceGrantError::GrantLimit);
        }
        self.append(WorkspaceGrantEvent::Registered {
            definition: definition.clone(),
        })?;
        Ok(view(
            self.projections
                .get(&definition.grant_id)
                .ok_or(WorkspaceGrantError::JournalProjectionMismatch)?,
        ))
    }

    /// Replace a grant whose approved directory inode was exchanged by one
    /// exact, independently retained publication. Revocation of the previous
    /// grant and creation of the replacement are one journal event, so restart
    /// cannot observe an active stale grant or an unrecorded replacement.
    /// Existing conversation bindings are inherited but remain unusable until
    /// the replacement catalog snapshot reaches `Ready`.
    pub fn replace_after_publication(
        &mut self,
        request: WorkspaceGrantReplacement,
    ) -> Result<WorkspaceGrantReplacementReceipt, WorkspaceGrantError> {
        validate_timestamp(&request.replaced_at)?;
        if request
            .publication_receipt_sha256
            .as_bytes()
            .iter()
            .all(|byte| *byte == 0)
        {
            return Err(WorkspaceGrantError::InvalidReplacementEvidence);
        }
        if !request.previous_grant_id.is_v7()
            || request.previous_grant_id == request.replacement.grant_id
        {
            return Err(WorkspaceGrantError::InvalidIdentity);
        }
        let replacement = self.definition_for_registration(&request.replacement)?;

        if let Some(previous) = self.projections.get(&request.previous_grant_id)
            && previous.replaced_by == Some(replacement.grant_id)
        {
            let current = self
                .projections
                .get(&replacement.grant_id)
                .ok_or(WorkspaceGrantError::JournalProjectionMismatch)?;
            if current.definition != replacement
                || current.replaces != Some(request.previous_grant_id)
                || current.replacement_evidence_sha256 != Some(request.publication_receipt_sha256)
                || current.replacement_occurred_at.as_deref() != Some(request.replaced_at.as_str())
            {
                return Err(WorkspaceGrantError::GrantReplacementConflict(
                    replacement.grant_id,
                ));
            }
            return replacement_receipt(previous, current);
        }

        let previous = self
            .projections
            .get(&request.previous_grant_id)
            .ok_or(WorkspaceGrantError::UnknownGrant(request.previous_grant_id))?;
        if previous.status != WorkspaceGrantStatus::Active {
            return Err(WorkspaceGrantError::Revoked);
        }
        if previous.definition.owner_id != replacement.owner_id
            || previous.definition.profile_id != replacement.profile_id
            || previous.definition.project_id != replacement.project_id
            || previous.definition.name != replacement.name
            || previous.definition.canonical_root != replacement.canonical_root
        {
            return Err(WorkspaceGrantError::ReplacementScopeMismatch);
        }
        if previous.definition.root_device == replacement.root_device
            && previous.definition.root_inode == replacement.root_inode
        {
            return Err(WorkspaceGrantError::RootIdentityUnchanged);
        }
        if self.projections.contains_key(&replacement.grant_id) {
            return Err(WorkspaceGrantError::GrantReplacementConflict(
                replacement.grant_id,
            ));
        }
        if self.projections.len() >= MAX_GRANTS {
            return Err(WorkspaceGrantError::GrantLimit);
        }

        self.append(WorkspaceGrantEvent::Replaced {
            previous_grant_id: request.previous_grant_id,
            definition: replacement.clone(),
            publication_receipt_sha256: request.publication_receipt_sha256,
            occurred_at: request.replaced_at,
        })?;
        let previous = self
            .projections
            .get(&request.previous_grant_id)
            .ok_or(WorkspaceGrantError::JournalProjectionMismatch)?;
        let replacement = self
            .projections
            .get(&replacement.grant_id)
            .ok_or(WorkspaceGrantError::JournalProjectionMismatch)?;
        replacement_receipt(previous, replacement)
    }

    pub fn begin_index(
        &mut self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        occurred_at: &str,
    ) -> Result<WorkspaceGrantView, WorkspaceGrantError> {
        validate_timestamp(occurred_at)?;
        let projection = self.require_active(grant_id, owner_id)?;
        if projection.index_state == WorkspaceGrantIndexState::Indexing {
            return Ok(view(projection));
        }
        self.append(WorkspaceGrantEvent::IndexStarted {
            grant_id,
            owner_id,
            occurred_at: occurred_at.into(),
        })?;
        self.get(grant_id)
    }

    pub fn complete_index_from_catalog(
        &mut self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        catalog: &ProjectCatalog,
        indexed_at: &str,
    ) -> Result<WorkspaceGrantView, WorkspaceGrantError> {
        validate_timestamp(indexed_at)?;
        let projection = self.require_active(grant_id, owner_id)?;
        if projection.index_state != WorkspaceGrantIndexState::Indexing {
            return Err(WorkspaceGrantError::IndexNotRunning);
        }
        if projection.definition.project_id != catalog.project_id()
            || projection.definition.canonical_root != catalog.project_root()
        {
            return Err(WorkspaceGrantError::CatalogScopeMismatch);
        }
        verify_root_identity(&projection.definition)?;
        let snapshot = catalog
            .current_snapshot()?
            .ok_or(WorkspaceGrantError::CatalogMissingSnapshot)?;
        if snapshot.project_id != projection.definition.project_id {
            return Err(WorkspaceGrantError::CatalogScopeMismatch);
        }
        let receipt = WorkspaceGrantIndexReceipt {
            project_id: snapshot.project_id,
            snapshot_sha256: snapshot.snapshot_sha256,
            workspace_revision: snapshot.workspace_revision,
            manifest_sha256: snapshot.manifest_sha256,
            indexed_files: snapshot.summary.indexed_files,
            indexed_text_bytes: snapshot.summary.indexed_text_bytes,
            indexed_at: indexed_at.into(),
        };
        self.append(WorkspaceGrantEvent::IndexReady {
            grant_id,
            owner_id,
            receipt,
        })?;
        self.get(grant_id)
    }

    pub fn fail_index(
        &mut self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        failure_kind: &str,
        occurred_at: &str,
    ) -> Result<WorkspaceGrantView, WorkspaceGrantError> {
        validate_failure_kind(failure_kind)?;
        validate_timestamp(occurred_at)?;
        let projection = self.require_active(grant_id, owner_id)?;
        if projection.index_state != WorkspaceGrantIndexState::Indexing {
            return Err(WorkspaceGrantError::IndexNotRunning);
        }
        self.append(WorkspaceGrantEvent::IndexFailed {
            grant_id,
            owner_id,
            failure_kind: failure_kind.into(),
            occurred_at: occurred_at.into(),
        })?;
        self.get(grant_id)
    }

    pub fn recover_interrupted(&mut self, occurred_at: &str) -> Result<usize, WorkspaceGrantError> {
        validate_timestamp(occurred_at)?;
        let interrupted = self
            .projections
            .values()
            .filter(|projection| {
                projection.status == WorkspaceGrantStatus::Active
                    && projection.index_state == WorkspaceGrantIndexState::Indexing
            })
            .map(|projection| {
                (
                    projection.definition.grant_id,
                    projection.definition.owner_id,
                )
            })
            .collect::<Vec<_>>();
        for (grant_id, owner_id) in &interrupted {
            self.append(WorkspaceGrantEvent::IndexFailed {
                grant_id: *grant_id,
                owner_id: *owner_id,
                failure_kind: "controller_restart_interrupted_index".into(),
                occurred_at: occurred_at.into(),
            })?;
        }
        Ok(interrupted.len())
    }

    pub fn attach(
        &mut self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
        occurred_at: &str,
    ) -> Result<WorkspaceGrantView, WorkspaceGrantError> {
        validate_timestamp(occurred_at)?;
        let projection = self.require_scope(grant_id, owner_id, profile_id)?;
        if projection.index_state != WorkspaceGrantIndexState::Ready {
            return Err(WorkspaceGrantError::IndexNotReady);
        }
        if projection.attached_conversations.contains(&conversation_id) {
            return Ok(view(projection));
        }
        if projection.attached_conversations.len() >= MAX_BINDINGS_PER_GRANT {
            return Err(WorkspaceGrantError::BindingLimit);
        }
        self.append(WorkspaceGrantEvent::Attached {
            grant_id,
            owner_id,
            profile_id,
            conversation_id,
            occurred_at: occurred_at.into(),
        })?;
        self.get(grant_id)
    }

    pub fn detach(
        &mut self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
        occurred_at: &str,
    ) -> Result<WorkspaceGrantView, WorkspaceGrantError> {
        validate_timestamp(occurred_at)?;
        let projection = self.require_scope(grant_id, owner_id, profile_id)?;
        if !projection.attached_conversations.contains(&conversation_id) {
            return Ok(view(projection));
        }
        self.append(WorkspaceGrantEvent::Detached {
            grant_id,
            owner_id,
            profile_id,
            conversation_id,
            occurred_at: occurred_at.into(),
        })?;
        self.get(grant_id)
    }

    pub fn revoke(
        &mut self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        occurred_at: &str,
    ) -> Result<WorkspaceGrantView, WorkspaceGrantError> {
        validate_timestamp(occurred_at)?;
        let projection = self
            .projections
            .get(&grant_id)
            .ok_or(WorkspaceGrantError::UnknownGrant(grant_id))?;
        if projection.definition.owner_id != owner_id {
            return Err(WorkspaceGrantError::ScopeMismatch);
        }
        if projection.status == WorkspaceGrantStatus::Revoked {
            return Ok(view(projection));
        }
        self.append(WorkspaceGrantEvent::Revoked {
            grant_id,
            owner_id,
            occurred_at: occurred_at.into(),
        })?;
        self.get(grant_id)
    }

    pub fn authorize_project_read(
        &self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
        expected_workspace_revision: Sha256Digest,
        catalog: &ProjectCatalog,
    ) -> Result<WorkspaceReadAuthority, WorkspaceGrantError> {
        let projection = self.require_scope(grant_id, owner_id, profile_id)?;
        if projection.index_state != WorkspaceGrantIndexState::Ready
            || !projection.attached_conversations.contains(&conversation_id)
        {
            return Err(WorkspaceGrantError::NotAuthorized);
        }
        let receipt = projection
            .index_receipt
            .as_ref()
            .ok_or(WorkspaceGrantError::JournalProjectionMismatch)?;
        if receipt.workspace_revision != expected_workspace_revision
            || catalog.project_id() != projection.definition.project_id
            || catalog.project_root() != projection.definition.canonical_root
        {
            return Err(WorkspaceGrantError::CatalogScopeMismatch);
        }
        verify_root_identity(&projection.definition)?;
        let snapshot = catalog.require_snapshot(expected_workspace_revision)?;
        if snapshot.snapshot_sha256 != receipt.snapshot_sha256
            || snapshot.manifest_sha256 != receipt.manifest_sha256
        {
            return Err(WorkspaceGrantError::StaleIndexReceipt);
        }
        Ok(WorkspaceReadAuthority {
            grant_id,
            owner_id,
            profile_id,
            conversation_id,
            project_id: projection.definition.project_id,
            canonical_root: projection.definition.canonical_root.clone(),
            snapshot_sha256: receipt.snapshot_sha256,
            workspace_revision: receipt.workspace_revision,
            read_only: true,
            untrusted: true,
            grants_capability: false,
        })
    }

    pub fn get(
        &self,
        grant_id: WorkspaceGrantId,
    ) -> Result<WorkspaceGrantView, WorkspaceGrantError> {
        self.projections
            .get(&grant_id)
            .map(view)
            .ok_or(WorkspaceGrantError::UnknownGrant(grant_id))
    }

    pub fn attached(
        &self,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
    ) -> Vec<WorkspaceGrantView> {
        self.projections
            .values()
            .filter(|projection| {
                projection.status == WorkspaceGrantStatus::Active
                    && projection.definition.owner_id == owner_id
                    && projection.definition.profile_id == profile_id
                    && projection.attached_conversations.contains(&conversation_id)
            })
            .map(view)
            .collect()
    }

    pub fn integrity_check(&self) -> Result<(), WorkspaceGrantError> {
        let (projections, records, last_record_sha256) = load_journal(&self.journal_path)?;
        if records != self.records
            || last_record_sha256 != self.last_record_sha256
            || !projections_match(&projections, &self.projections)
        {
            return Err(WorkspaceGrantError::JournalProjectionMismatch);
        }
        Ok(())
    }

    fn definition_for_registration(
        &self,
        registration: &WorkspaceGrantRegistration,
    ) -> Result<WorkspaceGrantDefinition, WorkspaceGrantError> {
        validate_name(&registration.name)?;
        validate_timestamp(&registration.registered_at)?;
        if !registration.grant_id.is_v7()
            || !registration.owner_id.is_v7()
            || !registration.profile_id.is_v7()
            || !registration.project_id.is_v7()
        {
            return Err(WorkspaceGrantError::InvalidIdentity);
        }
        let supplied = fs::symlink_metadata(&registration.root_path)?;
        if supplied.file_type().is_symlink() {
            return Err(WorkspaceGrantError::UnsafeRoot(
                registration.root_path.clone(),
            ));
        }
        let canonical_root = registration.root_path.canonicalize()?;
        let metadata = fs::metadata(&canonical_root)?;
        if !metadata.is_dir() {
            return Err(WorkspaceGrantError::DirectoryRequired(canonical_root));
        }
        if self.forbidden_exact_roots.contains(&canonical_root)
            || self.state_dir.starts_with(&canonical_root)
            || canonical_root.starts_with(&self.state_dir)
        {
            return Err(WorkspaceGrantError::ForbiddenRoot(canonical_root));
        }
        let identity = Root::open(&canonical_root)?.identity()?;
        definition(registration, canonical_root, identity.device, identity.inode)
    }

    fn require_active(
        &self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
    ) -> Result<&GrantProjection, WorkspaceGrantError> {
        let projection = self
            .projections
            .get(&grant_id)
            .ok_or(WorkspaceGrantError::UnknownGrant(grant_id))?;
        if projection.definition.owner_id != owner_id {
            return Err(WorkspaceGrantError::ScopeMismatch);
        }
        if projection.status != WorkspaceGrantStatus::Active {
            return Err(WorkspaceGrantError::Revoked);
        }
        Ok(projection)
    }

    fn require_scope(
        &self,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
    ) -> Result<&GrantProjection, WorkspaceGrantError> {
        let projection = self.require_active(grant_id, owner_id)?;
        if projection.definition.profile_id != profile_id {
            return Err(WorkspaceGrantError::ScopeMismatch);
        }
        Ok(projection)
    }

    fn append(&mut self, event: WorkspaceGrantEvent) -> Result<(), WorkspaceGrantError> {
        let sequence = self
            .records
            .checked_add(1)
            .ok_or(WorkspaceGrantError::JournalLimit)?;
        let record_sha256 = event_record_digest(sequence, self.last_record_sha256, &event)?;
        let record = WorkspaceGrantEventRecord {
            version: WORKSPACE_GRANT_VERSION,
            sequence,
            previous_record_sha256: self.last_record_sha256,
            event,
            record_sha256,
        };
        let mut bytes = serde_json::to_vec(&record)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(WorkspaceGrantError::RecordLimit);
        }
        bytes.push(b'\n');
        let existing_bytes = fs::metadata(&self.journal_path).map_or(0, |metadata| metadata.len());
        if existing_bytes.saturating_add(bytes.len() as u64) > MAX_JOURNAL_BYTES {
            return Err(WorkspaceGrantError::JournalLimit);
        }
        validate_journal_object(&self.journal_path)?;
        let mut file = match private_fs::create_file(&self.journal_path, true) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists =>
                OpenOptions::new().append(true).open(&self.journal_path)?,
            Err(error) => return Err(error.into()),
        };
        file.write_all(&bytes)?;
        file.sync_all()?;
        apply_event(&mut self.projections, &record.event)?;
        self.records = sequence;
        self.last_record_sha256 = Some(record_sha256);
        sync_directory(&self.state_dir)?;
        Ok(())
    }
}

fn definition(
    registration: &WorkspaceGrantRegistration,
    canonical_root: PathBuf,
    root_device: u64,
    root_inode: u64,
) -> Result<WorkspaceGrantDefinition, WorkspaceGrantError> {
    let identity = WorkspaceGrantDefinitionIdentity {
        version: WORKSPACE_GRANT_VERSION,
        grant_id: registration.grant_id,
        owner_id: registration.owner_id,
        profile_id: registration.profile_id,
        project_id: registration.project_id,
        name: &registration.name,
        canonical_root: &canonical_root,
        root_device,
        root_inode,
        read_only: true,
        untrusted: true,
        grants_capability: false,
        registered_at: &registration.registered_at,
    };
    let definition_sha256 = Sha256Digest::hash(&serde_json::to_vec(&identity)?);
    Ok(WorkspaceGrantDefinition {
        version: WORKSPACE_GRANT_VERSION,
        grant_id: registration.grant_id,
        owner_id: registration.owner_id,
        profile_id: registration.profile_id,
        project_id: registration.project_id,
        name: registration.name.clone(),
        canonical_root,
        root_device,
        root_inode,
        read_only: true,
        untrusted: true,
        grants_capability: false,
        registered_at: registration.registered_at.clone(),
        definition_sha256,
    })
}

fn event_record_digest(
    sequence: u64,
    previous_record_sha256: Option<Sha256Digest>,
    event: &WorkspaceGrantEvent,
) -> Result<Sha256Digest, WorkspaceGrantError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(
        &WorkspaceGrantEventIdentity {
            version: WORKSPACE_GRANT_VERSION,
            sequence,
            previous_record_sha256,
            event,
        },
    )?))
}

fn load_journal(journal_path: &Path) -> Result<LoadedWorkspaceGrants, WorkspaceGrantError> {
    if !journal_path.exists() {
        return Ok((BTreeMap::new(), 0, None));
    }
    let metadata = fs::metadata(journal_path)?;
    if metadata.len() > MAX_JOURNAL_BYTES || !private_fs::is_private(journal_path)? {
        return Err(WorkspaceGrantError::UnsafeJournal);
    }
    let mut projections = BTreeMap::new();
    let mut records = 0_u64;
    let mut previous = None;
    for line in BufReader::new(File::open(journal_path)?).lines() {
        let line = line?;
        if line.is_empty() || line.len() > MAX_RECORD_BYTES {
            return Err(WorkspaceGrantError::CorruptJournal);
        }
        let record: WorkspaceGrantEventRecord = serde_json::from_str(&line)?;
        if record.version != WORKSPACE_GRANT_VERSION
            || record.sequence != records.saturating_add(1)
            || record.previous_record_sha256 != previous
            || event_record_digest(record.sequence, previous, &record.event)?
                != record.record_sha256
        {
            return Err(WorkspaceGrantError::CorruptJournal);
        }
        apply_event(&mut projections, &record.event)?;
        records = record.sequence;
        previous = Some(record.record_sha256);
    }
    Ok((projections, records, previous))
}

#[allow(clippy::too_many_lines)]
fn apply_event(
    projections: &mut BTreeMap<WorkspaceGrantId, GrantProjection>,
    event: &WorkspaceGrantEvent,
) -> Result<(), WorkspaceGrantError> {
    match event {
        WorkspaceGrantEvent::Registered { definition } => {
            if validate_definition(definition).is_err()
                || !definition_identity_matches(definition)?
                || definition.version != WORKSPACE_GRANT_VERSION
                || !definition.read_only
                || !definition.untrusted
                || definition.grants_capability
                || projections.contains_key(&definition.grant_id)
                || projections.len() >= MAX_GRANTS
            {
                return Err(WorkspaceGrantError::CorruptJournal);
            }
            projections.insert(
                definition.grant_id,
                GrantProjection {
                    definition: definition.clone(),
                    status: WorkspaceGrantStatus::Active,
                    index_state: WorkspaceGrantIndexState::NotIndexed,
                    index_receipt: None,
                    failure_count: 0,
                    last_failure_kind: None,
                    attached_conversations: BTreeSet::new(),
                    inherited_conversations: BTreeSet::new(),
                    replaces: None,
                    replaced_by: None,
                    replacement_evidence_sha256: None,
                    replacement_occurred_at: None,
                },
            );
        }
        WorkspaceGrantEvent::IndexStarted {
            grant_id,
            owner_id,
            occurred_at,
        } => {
            validate_timestamp(occurred_at)?;
            let projection = require_event_scope(projections, *grant_id, *owner_id, None)?;
            if projection.index_state == WorkspaceGrantIndexState::Indexing {
                return Err(WorkspaceGrantError::CorruptJournal);
            }
            projection.index_state = WorkspaceGrantIndexState::Indexing;
            projection.index_receipt = None;
            projection.last_failure_kind = None;
        }
        WorkspaceGrantEvent::IndexReady {
            grant_id,
            owner_id,
            receipt,
        } => {
            validate_timestamp(&receipt.indexed_at)?;
            let projection = require_event_scope(projections, *grant_id, *owner_id, None)?;
            if projection.index_state != WorkspaceGrantIndexState::Indexing
                || receipt.project_id != projection.definition.project_id
            {
                return Err(WorkspaceGrantError::CorruptJournal);
            }
            projection.index_state = WorkspaceGrantIndexState::Ready;
            projection.index_receipt = Some(receipt.clone());
        }
        WorkspaceGrantEvent::IndexFailed {
            grant_id,
            owner_id,
            failure_kind,
            occurred_at,
        } => {
            validate_timestamp(occurred_at)?;
            validate_failure_kind(failure_kind)?;
            let projection = require_event_scope(projections, *grant_id, *owner_id, None)?;
            if projection.index_state != WorkspaceGrantIndexState::Indexing {
                return Err(WorkspaceGrantError::CorruptJournal);
            }
            projection.index_state = WorkspaceGrantIndexState::Failed;
            projection.index_receipt = None;
            projection.failure_count = projection
                .failure_count
                .checked_add(1)
                .ok_or(WorkspaceGrantError::CorruptJournal)?;
            projection.last_failure_kind = Some(failure_kind.clone());
        }
        WorkspaceGrantEvent::Attached {
            grant_id,
            owner_id,
            profile_id,
            conversation_id,
            occurred_at,
        } => {
            validate_timestamp(occurred_at)?;
            let projection =
                require_event_scope(projections, *grant_id, *owner_id, Some(*profile_id))?;
            if projection.index_state != WorkspaceGrantIndexState::Ready
                || projection.attached_conversations.len() >= MAX_BINDINGS_PER_GRANT
                || !projection.attached_conversations.insert(*conversation_id)
            {
                return Err(WorkspaceGrantError::CorruptJournal);
            }
        }
        WorkspaceGrantEvent::Detached {
            grant_id,
            owner_id,
            profile_id,
            conversation_id,
            occurred_at,
        } => {
            validate_timestamp(occurred_at)?;
            let projection =
                require_event_scope(projections, *grant_id, *owner_id, Some(*profile_id))?;
            if !projection.attached_conversations.remove(conversation_id) {
                return Err(WorkspaceGrantError::CorruptJournal);
            }
        }
        WorkspaceGrantEvent::Revoked {
            grant_id,
            owner_id,
            occurred_at,
        } => {
            validate_timestamp(occurred_at)?;
            let projection = require_event_scope(projections, *grant_id, *owner_id, None)?;
            projection.status = WorkspaceGrantStatus::Revoked;
            projection.index_state = WorkspaceGrantIndexState::NotIndexed;
            projection.index_receipt = None;
            projection.attached_conversations.clear();
        }
        WorkspaceGrantEvent::Replaced {
            previous_grant_id,
            definition,
            publication_receipt_sha256,
            occurred_at,
        } => {
            validate_timestamp(occurred_at)?;
            if validate_definition(definition).is_err()
                || !definition_identity_matches(definition)?
                || publication_receipt_sha256
                    .as_bytes()
                    .iter()
                    .all(|byte| *byte == 0)
                || projections.contains_key(&definition.grant_id)
                || projections.len() >= MAX_GRANTS
            {
                return Err(WorkspaceGrantError::CorruptJournal);
            }
            let previous = projections
                .get(previous_grant_id)
                .ok_or(WorkspaceGrantError::CorruptJournal)?;
            if previous.status != WorkspaceGrantStatus::Active
                || previous.replaced_by.is_some()
                || previous.definition.grant_id == definition.grant_id
                || previous.definition.owner_id != definition.owner_id
                || previous.definition.profile_id != definition.profile_id
                || previous.definition.project_id != definition.project_id
                || previous.definition.name != definition.name
                || previous.definition.canonical_root != definition.canonical_root
                || previous.definition.root_device == definition.root_device
                    && previous.definition.root_inode == definition.root_inode
            {
                return Err(WorkspaceGrantError::CorruptJournal);
            }
            let inherited_conversations = previous.attached_conversations.clone();
            let previous = projections
                .get_mut(previous_grant_id)
                .ok_or(WorkspaceGrantError::CorruptJournal)?;
            previous.status = WorkspaceGrantStatus::Revoked;
            previous.index_state = WorkspaceGrantIndexState::NotIndexed;
            previous.index_receipt = None;
            previous.attached_conversations.clear();
            previous.replaced_by = Some(definition.grant_id);
            previous.replacement_evidence_sha256 = Some(*publication_receipt_sha256);
            previous.replacement_occurred_at = Some(occurred_at.clone());
            projections.insert(
                definition.grant_id,
                GrantProjection {
                    definition: definition.clone(),
                    status: WorkspaceGrantStatus::Active,
                    index_state: WorkspaceGrantIndexState::NotIndexed,
                    index_receipt: None,
                    failure_count: 0,
                    last_failure_kind: None,
                    attached_conversations: inherited_conversations.clone(),
                    inherited_conversations,
                    replaces: Some(*previous_grant_id),
                    replaced_by: None,
                    replacement_evidence_sha256: Some(*publication_receipt_sha256),
                    replacement_occurred_at: Some(occurred_at.clone()),
                },
            );
        }
    }
    Ok(())
}

fn require_event_scope(
    projections: &mut BTreeMap<WorkspaceGrantId, GrantProjection>,
    grant_id: WorkspaceGrantId,
    owner_id: OwnerId,
    profile_id: Option<ProfileId>,
) -> Result<&mut GrantProjection, WorkspaceGrantError> {
    let projection = projections
        .get_mut(&grant_id)
        .ok_or(WorkspaceGrantError::CorruptJournal)?;
    if projection.status != WorkspaceGrantStatus::Active
        || projection.definition.owner_id != owner_id
        || profile_id.is_some_and(|value| projection.definition.profile_id != value)
    {
        return Err(WorkspaceGrantError::CorruptJournal);
    }
    Ok(projection)
}

fn definition_identity_matches(
    definition: &WorkspaceGrantDefinition,
) -> Result<bool, WorkspaceGrantError> {
    let identity = WorkspaceGrantDefinitionIdentity {
        version: definition.version,
        grant_id: definition.grant_id,
        owner_id: definition.owner_id,
        profile_id: definition.profile_id,
        project_id: definition.project_id,
        name: &definition.name,
        canonical_root: &definition.canonical_root,
        root_device: definition.root_device,
        root_inode: definition.root_inode,
        read_only: definition.read_only,
        untrusted: definition.untrusted,
        grants_capability: definition.grants_capability,
        registered_at: &definition.registered_at,
    };
    Ok(Sha256Digest::hash(&serde_json::to_vec(&identity)?) == definition.definition_sha256)
}

fn validate_definition(definition: &WorkspaceGrantDefinition) -> Result<(), WorkspaceGrantError> {
    validate_name(&definition.name)?;
    validate_timestamp(&definition.registered_at)?;
    if !definition.grant_id.is_v7()
        || !definition.owner_id.is_v7()
        || !definition.profile_id.is_v7()
        || !definition.project_id.is_v7()
        || !definition.canonical_root.is_absolute()
        || definition.root_inode == 0
    {
        return Err(WorkspaceGrantError::CorruptJournal);
    }
    Ok(())
}

fn verify_root_identity(definition: &WorkspaceGrantDefinition) -> Result<(), WorkspaceGrantError> {
    let metadata = fs::symlink_metadata(&definition.canonical_root)?;
    let identity = Root::open(&definition.canonical_root)?.identity()?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || identity.device != definition.root_device
        || identity.inode != definition.root_inode
    {
        return Err(WorkspaceGrantError::RootIdentityChanged);
    }
    Ok(())
}

fn view(projection: &GrantProjection) -> WorkspaceGrantView {
    WorkspaceGrantView {
        definition: projection.definition.clone(),
        status: projection.status,
        index_state: projection.index_state,
        index_receipt: projection.index_receipt.clone(),
        failure_count: projection.failure_count,
        last_failure_kind: projection.last_failure_kind.clone(),
        attached_conversations: projection.attached_conversations.iter().copied().collect(),
        inherited_conversations: projection.inherited_conversations.iter().copied().collect(),
        replaces: projection.replaces,
        replaced_by: projection.replaced_by,
        replacement_evidence_sha256: projection.replacement_evidence_sha256,
        replacement_occurred_at: projection.replacement_occurred_at.clone(),
    }
}

fn replacement_receipt(
    previous: &GrantProjection,
    replacement: &GrantProjection,
) -> Result<WorkspaceGrantReplacementReceipt, WorkspaceGrantError> {
    let publication_receipt_sha256 = replacement
        .replacement_evidence_sha256
        .ok_or(WorkspaceGrantError::JournalProjectionMismatch)?;
    let replaced_at = replacement
        .replacement_occurred_at
        .clone()
        .ok_or(WorkspaceGrantError::JournalProjectionMismatch)?;
    Ok(WorkspaceGrantReplacementReceipt {
        previous: view(previous),
        replacement: view(replacement),
        inherited_conversations: replacement
            .inherited_conversations
            .iter()
            .copied()
            .collect(),
        publication_receipt_sha256,
        replaced_at,
    })
}

fn projections_match(
    left: &BTreeMap<WorkspaceGrantId, GrantProjection>,
    right: &BTreeMap<WorkspaceGrantId, GrantProjection>,
) -> bool {
    left.len() == right.len()
        && left.iter().all(|(grant_id, left)| {
            right
                .get(grant_id)
                .is_some_and(|right| view(left) == view(right))
        })
}

fn validate_name(name: &str) -> Result<(), WorkspaceGrantError> {
    if name.is_empty()
        || name.len() > 200
        || name.trim() != name
        || name.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(WorkspaceGrantError::InvalidName);
    }
    Ok(())
}

fn validate_timestamp(timestamp: &str) -> Result<(), WorkspaceGrantError> {
    if timestamp.is_empty()
        || timestamp.len() > 128
        || timestamp.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(WorkspaceGrantError::InvalidTimestamp);
    }
    Ok(())
}

fn validate_failure_kind(kind: &str) -> Result<(), WorkspaceGrantError> {
    if kind.is_empty()
        || kind.len() > 128
        || !kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(WorkspaceGrantError::InvalidFailureKind);
    }
    Ok(())
}

fn prepare_state_directory(path: &Path) -> Result<PathBuf, WorkspaceGrantError> {
    if path.as_os_str().is_empty() {
        return Err(WorkspaceGrantError::UnsafeStateDirectory);
    }
    if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(WorkspaceGrantError::UnsafeStateDirectory);
        }
    } else {
        private_fs::create_directory(path)?;
    }
    private_fs::restrict(path)?;
    Ok(path.canonicalize()?)
}

fn validate_journal_object(path: &Path) -> Result<(), WorkspaceGrantError> {
    if !path.exists() {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(WorkspaceGrantError::UnsafeJournal);
    }
    if !private_fs::is_private(path)? {
        return Err(WorkspaceGrantError::UnsafeJournal);
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), WorkspaceGrantError> {
    private_fs::sync_directory(path)?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum WorkspaceGrantError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Catalog(#[from] ProjectCatalogError),
    #[error("workspace grant identity must use UUIDv7 values")]
    InvalidIdentity,
    #[error("workspace grant name is invalid")]
    InvalidName,
    #[error("workspace grant timestamp is invalid")]
    InvalidTimestamp,
    #[error("workspace grant failure kind is invalid")]
    InvalidFailureKind,
    #[error("workspace grant root is a symlink or unsafe: {0}")]
    UnsafeRoot(PathBuf),
    #[error("workspace grant root must be a directory; individual files use attachments: {0}")]
    DirectoryRequired(PathBuf),
    #[error("workspace grant root is forbidden: {0}")]
    ForbiddenRoot(PathBuf),
    #[error("workspace grant state directory is unsafe")]
    UnsafeStateDirectory,
    #[error("workspace grant journal object or permissions are unsafe")]
    UnsafeJournal,
    #[error("workspace grant journal is corrupt, torn, reordered, or identity-invalid")]
    CorruptJournal,
    #[error("workspace grant journal projection differs after independent replay")]
    JournalProjectionMismatch,
    #[error("workspace grant journal size limit was reached")]
    JournalLimit,
    #[error("workspace grant event record size limit was reached")]
    RecordLimit,
    #[error("workspace grant count limit was reached")]
    GrantLimit,
    #[error("workspace grant binding limit was reached")]
    BindingLimit,
    #[error("workspace grant ID {0} was reused for a different definition")]
    GrantIdentityConflict(WorkspaceGrantId),
    #[error("workspace grant replacement evidence digest is invalid")]
    InvalidReplacementEvidence,
    #[error("workspace grant replacement does not preserve the approved scope")]
    ReplacementScopeMismatch,
    #[error("workspace grant replacement still has the prior directory identity")]
    RootIdentityUnchanged,
    #[error("workspace grant replacement ID {0} conflicts with retained state")]
    GrantReplacementConflict(WorkspaceGrantId),
    #[error("workspace grant {0} does not exist")]
    UnknownGrant(WorkspaceGrantId),
    #[error("workspace grant owner or profile scope does not match")]
    ScopeMismatch,
    #[error("workspace grant was revoked")]
    Revoked,
    #[error("workspace grant index is not running")]
    IndexNotRunning,
    #[error("workspace grant index is not ready")]
    IndexNotReady,
    #[error("workspace grant is not attached to the requested conversation")]
    NotAuthorized,
    #[error("workspace grant root identity changed after approval")]
    RootIdentityChanged,
    #[error("project catalog does not match the exact workspace grant scope")]
    CatalogScopeMismatch,
    #[error("project catalog has no current snapshot")]
    CatalogMissingSnapshot,
    #[error("workspace grant index receipt is stale or mismatched")]
    StaleIndexReceipt,
}
