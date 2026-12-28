//! Restart-safe production reconciliation after an accepted directory publish.

use super::{
    AgentWorkflowError, AgentWorkflowManager, AgentWorkflowPromotionReceipt,
    AgentWorkflowPromotionRequest, ShadowWorkspaceManager, WorkspacePublicationError,
    WorkspacePublicationManager, WorkspaceRollbackPolicy,
};
use local_ai_core::{ActionId, ConversationId, Sha256Digest, WorkbenchId, WorkspaceGrantId};
use local_ai_memory::MemoryStore;
use local_ai_project::{
    ProjectCatalog, ProjectCatalogError, ProjectIndexLimits, WorkspaceGrantDefinition,
    WorkspaceGrantError, WorkspaceGrantIndexState, WorkspaceGrantRegistration,
    WorkspaceGrantReplacement, WorkspaceGrantReplacementReceipt, WorkspaceGrantStatus,
    WorkspaceGrantStore,
};
use local_ai_store::{EvidenceError, EvidenceStore};
#[cfg(target_os="linux")]
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};
#[cfg(target_os="linux")]
use std::os::unix::fs::{DirBuilderExt as _,MetadataExt as _,OpenOptionsExt as _,PermissionsExt as _};
use tempfile::{Builder, NamedTempFile};
use thiserror::Error;

const RECONCILIATION_VERSION: u16 = 1;
const INTENT_FILE: &str = "intent.json";
const PROMOTION_FILE: &str = "promotion.json";
const RECEIPT_FILE: &str = "receipt.json";
const LOCK_FILE: &str = "reconciliation.lock";
const MAX_RECORD_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePromotionReconciliationProfile {
    pub version: u16,
    pub state_root: PathBuf,
    pub project_limits: ProjectIndexLimits,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePromotionReconciliationRequest {
    pub workbench_id: WorkbenchId,
    pub promotion: AgentWorkflowPromotionRequest,
    pub reindexed_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePromotionReconciliationIntent {
    pub version: u16,
    pub publication_id: ActionId,
    pub request: WorkspacePromotionReconciliationRequest,
    pub source_grant: WorkspaceGrantDefinition,
    pub catalog_state_path: PathBuf,
    pub entry_path: PathBuf,
    pub profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DurablePromotionRecord {
    version: u16,
    publication_id: ActionId,
    intent_sha256: Sha256Digest,
    promotion: AgentWorkflowPromotionReceipt,
    integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePromotionReconciliationReceipt {
    pub version: u16,
    pub publication_id: ActionId,
    pub intent_sha256: Sha256Digest,
    pub promotion: AgentWorkflowPromotionReceipt,
    pub grant_replacement: WorkspaceGrantReplacementReceipt,
    pub catalog_state_path: PathBuf,
    pub project_snapshot_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub manifest_sha256: Sha256Digest,
    pub authorized_conversations: Vec<ConversationId>,
    pub reindexed_at: String,
    pub integrity_sha256: Sha256Digest,
}

pub struct WorkspacePromotionReconciliationManager {
    profile: WorkspacePromotionReconciliationProfile,
    profile_sha256: Sha256Digest,
    entries_root: PathBuf,
    catalogs_root: PathBuf,
    _lock: File,
}

impl WorkspacePromotionReconciliationManager {
    pub fn open(
        mut profile: WorkspacePromotionReconciliationProfile,
    ) -> Result<Self, WorkspacePromotionReconciliationError> {
        validate_profile(&profile)?;
        create_private_directory(&profile.state_root)?;
        profile.state_root = profile.state_root.canonicalize()?;
        validate_private_directory(&profile.state_root)?;
        let entries_root = profile.state_root.join("entries");
        let catalogs_root = profile.state_root.join("catalogs");
        create_private_directory(&entries_root)?;
        create_private_directory(&catalogs_root)?;
        let lock = open_private_lock(&profile.state_root.join(LOCK_FILE))?;
        #[cfg(target_os="linux")]
        let locked=flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(std::io::Error::from);
        #[cfg(windows)]
        let locked=lock.try_lock().map_err(std::io::Error::other);
        locked
            .map_err(|_| WorkspacePromotionReconciliationError::LockUnavailable)?;
        let profile_sha256 = digest_json(&profile)?;
        Ok(Self {
            profile,
            profile_sha256,
            entries_root,
            catalogs_root,
            _lock: lock,
        })
    }

    #[must_use]
    pub const fn profile(&self) -> &WorkspacePromotionReconciliationProfile {
        &self.profile
    }

    pub fn prepare(
        &self,
        evidence: &EvidenceStore,
        grants: &WorkspaceGrantStore,
        request: &WorkspacePromotionReconciliationRequest,
    ) -> Result<WorkspacePromotionReconciliationIntent, WorkspacePromotionReconciliationError> {
        validate_request(request)?;
        validate_approval_evidence(evidence, &request.promotion)?;
        let entry_path = self.entry_path(request.promotion.approval.publication_id);
        if entry_path.exists() {
            let intent = self.load_intent(evidence, grants, &entry_path)?;
            if intent.request != *request {
                return Err(WorkspacePromotionReconciliationError::ChangedReplay);
            }
            return Ok(intent);
        }
        let source = grants.get(request.promotion.approval.source_grant_id)?;
        if source.status != WorkspaceGrantStatus::Active
            || source.replaced_by.is_some()
            || source.definition.owner_id != request.promotion.approval.owner_id
            || source.definition.canonical_root != request.promotion.approval.destination
        {
            return Err(WorkspacePromotionReconciliationError::SourceGrantMismatch);
        }
        validate_disjoint_root(&source.definition.canonical_root, &self.profile.state_root)?;
        let catalog_state_path = self
            .catalogs_root
            .join(format!("{}.sqlite3", source.definition.project_id));
        let mut intent = WorkspacePromotionReconciliationIntent {
            version: RECONCILIATION_VERSION,
            publication_id: request.promotion.approval.publication_id,
            request: request.clone(),
            source_grant: source.definition,
            catalog_state_path,
            entry_path: entry_path.clone(),
            profile_sha256: self.profile_sha256,
            integrity_sha256: zero_digest(),
        };
        intent.integrity_sha256 = record_digest(&intent)?;
        publish_entry(&self.entries_root, &entry_path, &intent)?;
        self.load_intent(evidence, grants, &entry_path)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_directory(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workflow: &AgentWorkflowManager,
        grants: &mut WorkspaceGrantStore,
        publisher: &WorkspacePublicationManager,
        request: &WorkspacePromotionReconciliationRequest,
    ) -> Result<WorkspacePromotionReconciliationReceipt, WorkspacePromotionReconciliationError>
    {
        let intent = self.prepare(evidence, grants, request)?;
        if let Some(receipt) = load_record_optional::<WorkspacePromotionReconciliationReceipt>(
            &intent.entry_path.join(RECEIPT_FILE),
        )? {
            self.validate_completed(evidence, grants, publisher, &intent, &receipt)?;
            return Ok(receipt);
        }
        let promotion = Self::reconcile_promotion(
            memory, evidence, shadow, workflow, grants, publisher, &intent,
        )?;
        let grant_replacement = reconcile_grant(grants, &intent, &promotion)?;
        let mut catalog = ProjectCatalog::open(
            &intent.catalog_state_path,
            intent.source_grant.project_id,
            &intent.source_grant.canonical_root,
            self.profile.project_limits,
            &intent.request.reindexed_at,
        )?;
        catalog.refresh(&intent.request.reindexed_at)?;
        let snapshot = catalog
            .current_snapshot()?
            .ok_or(WorkspacePromotionReconciliationError::CatalogMissingSnapshot)?;
        reconcile_index(
            grants,
            &grant_replacement,
            &catalog,
            &intent.request.reindexed_at,
        )?;
        let authorized_conversations = authorize_inherited(
            grants,
            &grant_replacement,
            &catalog,
            snapshot.workspace_revision,
        )?;
        let mut receipt = WorkspacePromotionReconciliationReceipt {
            version: RECONCILIATION_VERSION,
            publication_id: intent.publication_id,
            intent_sha256: digest_json(&intent)?,
            promotion,
            grant_replacement,
            catalog_state_path: intent.catalog_state_path.clone(),
            project_snapshot_sha256: snapshot.snapshot_sha256,
            workspace_revision: snapshot.workspace_revision,
            manifest_sha256: snapshot.manifest_sha256,
            authorized_conversations,
            reindexed_at: intent.request.reindexed_at.clone(),
            integrity_sha256: zero_digest(),
        };
        receipt.integrity_sha256 = record_digest(&receipt)?;
        write_record_once(
            &intent.entry_path.join(RECEIPT_FILE),
            &serde_json::to_vec(&receipt)?,
        )?;
        self.validate_completed(evidence, grants, publisher, &intent, &receipt)?;
        Ok(receipt)
    }

    fn reconcile_promotion(
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workflow: &AgentWorkflowManager,
        grants: &WorkspaceGrantStore,
        publisher: &WorkspacePublicationManager,
        intent: &WorkspacePromotionReconciliationIntent,
    ) -> Result<AgentWorkflowPromotionReceipt, WorkspacePromotionReconciliationError> {
        let path = intent.entry_path.join(PROMOTION_FILE);
        if let Some(record) = load_record_optional::<DurablePromotionRecord>(&path)? {
            validate_promotion_record(evidence, publisher, intent, &record)?;
            return Ok(record.promotion);
        }
        let promotion = workflow.promote_directory_candidate(
            memory,
            evidence,
            shadow,
            grants,
            publisher,
            intent.request.workbench_id,
            &intent.request.promotion,
        )?;
        let mut record = DurablePromotionRecord {
            version: RECONCILIATION_VERSION,
            publication_id: intent.publication_id,
            intent_sha256: digest_json(intent)?,
            promotion,
            integrity_sha256: zero_digest(),
        };
        record.integrity_sha256 = record_digest(&record)?;
        write_record_once(&path, &serde_json::to_vec(&record)?)?;
        let stored = load_record::<DurablePromotionRecord>(&path)?;
        validate_promotion_record(evidence, publisher, intent, &stored)?;
        Ok(stored.promotion)
    }

    fn validate_completed(
        &self,
        evidence: &EvidenceStore,
        grants: &WorkspaceGrantStore,
        publisher: &WorkspacePublicationManager,
        intent: &WorkspacePromotionReconciliationIntent,
        receipt: &WorkspacePromotionReconciliationReceipt,
    ) -> Result<(), WorkspacePromotionReconciliationError> {
        if receipt.version != RECONCILIATION_VERSION
            || receipt.publication_id != intent.publication_id
            || receipt.intent_sha256 != digest_json(intent)?
            || receipt.catalog_state_path != intent.catalog_state_path
            || receipt.reindexed_at != intent.request.reindexed_at
            || receipt.integrity_sha256 != record_digest(receipt)?
        {
            return Err(WorkspacePromotionReconciliationError::IntegrityMismatch);
        }
        validate_promotion(evidence, publisher, intent, &receipt.promotion)?;
        validate_grant_replacement(grants, intent, receipt)?;
        let catalog = ProjectCatalog::open(
            &intent.catalog_state_path,
            intent.source_grant.project_id,
            &intent.source_grant.canonical_root,
            self.profile.project_limits,
            &intent.request.reindexed_at,
        )?;
        catalog.integrity_check()?;
        let snapshot = catalog
            .current_snapshot()?
            .ok_or(WorkspacePromotionReconciliationError::CatalogMissingSnapshot)?;
        if snapshot.snapshot_sha256 != receipt.project_snapshot_sha256
            || snapshot.workspace_revision != receipt.workspace_revision
            || snapshot.manifest_sha256 != receipt.manifest_sha256
        {
            return Err(WorkspacePromotionReconciliationError::IntegrityMismatch);
        }
        let authorized = authorize_inherited(
            grants,
            &receipt.grant_replacement,
            &catalog,
            receipt.workspace_revision,
        )?;
        if authorized != receipt.authorized_conversations {
            return Err(WorkspacePromotionReconciliationError::IntegrityMismatch);
        }
        Ok(())
    }

    fn load_intent(
        &self,
        evidence: &EvidenceStore,
        grants: &WorkspaceGrantStore,
        entry_path: &Path,
    ) -> Result<WorkspacePromotionReconciliationIntent, WorkspacePromotionReconciliationError> {
        validate_private_directory(entry_path)?;
        let intent =
            load_record::<WorkspacePromotionReconciliationIntent>(&entry_path.join(INTENT_FILE))?;
        validate_request(&intent.request)?;
        validate_approval_evidence(evidence, &intent.request.promotion)?;
        if intent.version != RECONCILIATION_VERSION
            || intent.publication_id != intent.request.promotion.approval.publication_id
            || intent.entry_path != entry_path
            || intent.profile_sha256 != self.profile_sha256
            || intent.catalog_state_path
                != self
                    .catalogs_root
                    .join(format!("{}.sqlite3", intent.source_grant.project_id))
            || intent.integrity_sha256 != record_digest(&intent)?
        {
            return Err(WorkspacePromotionReconciliationError::IntegrityMismatch);
        }
        let source = grants.get(intent.request.promotion.approval.source_grant_id)?;
        let replacement_matches = source.status == WorkspaceGrantStatus::Revoked
            && source.replaced_by == Some(intent.request.promotion.approval.replacement_grant_id);
        if source.definition != intent.source_grant
            || !(source.status == WorkspaceGrantStatus::Active || replacement_matches)
        {
            return Err(WorkspacePromotionReconciliationError::SourceGrantMismatch);
        }
        Ok(intent)
    }

    fn entry_path(&self, publication_id: ActionId) -> PathBuf {
        self.entries_root
            .join(format!("reconciliation-{publication_id}"))
    }
}

fn validate_grant_replacement(
    grants: &WorkspaceGrantStore,
    intent: &WorkspacePromotionReconciliationIntent,
    receipt: &WorkspacePromotionReconciliationReceipt,
) -> Result<(), WorkspacePromotionReconciliationError> {
    let previous = grants.get(intent.source_grant.grant_id)?;
    let replacement = grants.get(intent.request.promotion.approval.replacement_grant_id)?;
    let expected = &receipt.grant_replacement;
    if expected.previous.definition != intent.source_grant
        || previous.definition != intent.source_grant
        || previous.status != WorkspaceGrantStatus::Revoked
        || previous.replaced_by != Some(replacement.definition.grant_id)
        || replacement.definition != expected.replacement.definition
        || replacement.status != WorkspaceGrantStatus::Active
        || replacement.replaces != Some(previous.definition.grant_id)
        || replacement.replacement_evidence_sha256
            != Some(receipt.promotion.publication_evidence_sha256)
        || replacement.replacement_occurred_at.as_deref()
            != Some(intent.request.reindexed_at.as_str())
        || replacement.inherited_conversations != expected.inherited_conversations
        || expected.publication_receipt_sha256 != receipt.promotion.publication_evidence_sha256
        || expected.replaced_at != intent.request.reindexed_at
    {
        return Err(WorkspacePromotionReconciliationError::IntegrityMismatch);
    }
    Ok(())
}

fn reconcile_grant(
    grants: &mut WorkspaceGrantStore,
    intent: &WorkspacePromotionReconciliationIntent,
    promotion: &AgentWorkflowPromotionReceipt,
) -> Result<WorkspaceGrantReplacementReceipt, WorkspacePromotionReconciliationError> {
    if promotion.publication.rollback_policy
        != WorkspaceRollbackPolicy::RetainUntilExplicitOwnerAction
        || promotion.publication.destination != intent.source_grant.canonical_root
    {
        return Err(WorkspacePromotionReconciliationError::PromotionMismatch);
    }
    Ok(grants.replace_after_publication(WorkspaceGrantReplacement {
        previous_grant_id: intent.source_grant.grant_id,
        replacement: WorkspaceGrantRegistration {
            grant_id: intent.request.promotion.approval.replacement_grant_id,
            owner_id: intent.source_grant.owner_id,
            profile_id: intent.source_grant.profile_id,
            project_id: intent.source_grant.project_id,
            name: intent.source_grant.name.clone(),
            root_path: intent.source_grant.canonical_root.clone(),
            registered_at: intent.request.reindexed_at.clone(),
        },
        publication_receipt_sha256: promotion.publication_evidence_sha256,
        replaced_at: intent.request.reindexed_at.clone(),
    })?)
}

fn reconcile_index(
    grants: &mut WorkspaceGrantStore,
    replacement: &WorkspaceGrantReplacementReceipt,
    catalog: &ProjectCatalog,
    occurred_at: &str,
) -> Result<(), WorkspacePromotionReconciliationError> {
    let snapshot = catalog
        .current_snapshot()?
        .ok_or(WorkspacePromotionReconciliationError::CatalogMissingSnapshot)?;
    let current = grants.get(replacement.replacement.definition.grant_id)?;
    let already_ready = current.index_state == WorkspaceGrantIndexState::Ready
        && current.index_receipt.as_ref().is_some_and(|receipt| {
            receipt.snapshot_sha256 == snapshot.snapshot_sha256
                && receipt.workspace_revision == snapshot.workspace_revision
                && receipt.manifest_sha256 == snapshot.manifest_sha256
        });
    if already_ready {
        return Ok(());
    }
    grants.begin_index(
        replacement.replacement.definition.grant_id,
        replacement.replacement.definition.owner_id,
        occurred_at,
    )?;
    grants.complete_index_from_catalog(
        replacement.replacement.definition.grant_id,
        replacement.replacement.definition.owner_id,
        catalog,
        occurred_at,
    )?;
    Ok(())
}

fn authorize_inherited(
    grants: &WorkspaceGrantStore,
    replacement: &WorkspaceGrantReplacementReceipt,
    catalog: &ProjectCatalog,
    workspace_revision: Sha256Digest,
) -> Result<Vec<ConversationId>, WorkspacePromotionReconciliationError> {
    let definition = &replacement.replacement.definition;
    let mut authorized = replacement.inherited_conversations.clone();
    authorized.sort_unstable();
    for conversation_id in &authorized {
        grants.authorize_project_read(
            definition.grant_id,
            definition.owner_id,
            definition.profile_id,
            *conversation_id,
            workspace_revision,
            catalog,
        )?;
    }
    Ok(authorized)
}

fn validate_promotion_record(
    evidence: &EvidenceStore,
    publisher: &WorkspacePublicationManager,
    intent: &WorkspacePromotionReconciliationIntent,
    record: &DurablePromotionRecord,
) -> Result<(), WorkspacePromotionReconciliationError> {
    if record.version != RECONCILIATION_VERSION
        || record.publication_id != intent.publication_id
        || record.intent_sha256 != digest_json(intent)?
        || record.integrity_sha256 != record_digest(record)?
    {
        return Err(WorkspacePromotionReconciliationError::IntegrityMismatch);
    }
    validate_promotion(evidence, publisher, intent, &record.promotion)
}

fn validate_promotion(
    evidence: &EvidenceStore,
    publisher: &WorkspacePublicationManager,
    intent: &WorkspacePromotionReconciliationIntent,
    promotion: &AgentWorkflowPromotionReceipt,
) -> Result<(), WorkspacePromotionReconciliationError> {
    let publication = publisher.open_receipt(evidence, intent.publication_id)?;
    let bytes = serde_json::to_vec(&promotion.publication)?;
    if promotion.publication != publication
        || promotion.status != local_ai_controller::WorkbenchStatus::Completed
        || promotion.publication.owner_approval_sha256
            != intent.request.promotion.approval_evidence_sha256
        || promotion.publication.rollback_policy
            != WorkspaceRollbackPolicy::RetainUntilExplicitOwnerAction
        || Sha256Digest::hash(&bytes) != promotion.publication_evidence_sha256
    {
        return Err(WorkspacePromotionReconciliationError::PromotionMismatch);
    }
    let retained = evidence.verify(promotion.publication_evidence_sha256)?;
    if retained.bytes != bytes.len() as u64
        || evidence.read_verified(
            promotion.publication_evidence_sha256,
            retained.bytes,
            MAX_RECORD_BYTES,
        )? != bytes
    {
        return Err(WorkspacePromotionReconciliationError::PromotionMismatch);
    }
    Ok(())
}

fn validate_request(
    request: &WorkspacePromotionReconciliationRequest,
) -> Result<(), WorkspacePromotionReconciliationError> {
    let approval = &request.promotion.approval;
    if !request.workbench_id.is_v7()
        || request.workbench_id != approval.workbench_id
        || !approval.source_grant_id.is_v7()
        || !approval.replacement_grant_id.is_v7()
        || approval.source_grant_id == approval.replacement_grant_id
        || approval.replacement_grant_id
            != WorkspaceGrantId::from_uuid(approval.publication_id.as_uuid())
        || approval.rollback_policy != WorkspaceRollbackPolicy::RetainUntilExplicitOwnerAction
        || request.reindexed_at.is_empty()
        || request.reindexed_at.len() > 128
        || request
            .reindexed_at
            .bytes()
            .any(|byte| byte.is_ascii_control())
    {
        return Err(WorkspacePromotionReconciliationError::InvalidRequest);
    }
    Ok(())
}

fn validate_approval_evidence(
    evidence: &EvidenceStore,
    request: &AgentWorkflowPromotionRequest,
) -> Result<(), WorkspacePromotionReconciliationError> {
    let bytes = serde_json::to_vec(&request.approval)?;
    if Sha256Digest::hash(&bytes) != request.approval_evidence_sha256 {
        return Err(WorkspacePromotionReconciliationError::InvalidRequest);
    }
    let retained = evidence.verify(request.approval_evidence_sha256)?;
    if retained.bytes != bytes.len() as u64
        || evidence.read_verified(
            request.approval_evidence_sha256,
            retained.bytes,
            MAX_RECORD_BYTES,
        )? != bytes
    {
        return Err(WorkspacePromotionReconciliationError::InvalidRequest);
    }
    Ok(())
}

fn validate_profile(
    profile: &WorkspacePromotionReconciliationProfile,
) -> Result<(), WorkspacePromotionReconciliationError> {
    let limits = profile.project_limits;
    if profile.version != RECONCILIATION_VERSION
        || !profile.state_root.is_absolute()
        || profile.state_root == Path::new("/")
        || limits.max_discovered_files == 0
        || limits.max_indexed_files == 0
        || limits.max_indexed_files > limits.max_discovered_files
        || limits.max_text_file_bytes == 0
        || limits.max_opaque_file_bytes == 0
        || limits.max_total_text_bytes < limits.max_text_file_bytes
        || limits.max_instruction_bytes == 0
        || limits.max_instruction_bytes > limits.max_text_file_bytes
        || limits.max_scip_bytes == 0
        || limits.max_symbols == 0
        || limits.max_references == 0
    {
        return Err(WorkspacePromotionReconciliationError::InvalidProfile);
    }
    Ok(())
}

fn validate_disjoint_root(
    destination: &Path,
    state_root: &Path,
) -> Result<(), WorkspacePromotionReconciliationError> {
    let state_root = state_root.canonicalize()?;
    if destination.starts_with(&state_root) || state_root.starts_with(destination) {
        return Err(WorkspacePromotionReconciliationError::OverlappingState);
    }
    Ok(())
}

fn publish_entry(
    entries_root: &Path,
    entry_path: &Path,
    intent: &WorkspacePromotionReconciliationIntent,
) -> Result<(), WorkspacePromotionReconciliationError> {
    let staged = Builder::new()
        .prefix(".reconciliation-entry-")
        .tempdir_in(entries_root)?;
    #[cfg(target_os="linux")]
    fs::set_permissions(staged.path(), fs::Permissions::from_mode(0o700))?;
    #[cfg(windows)]
    local_ai_host::private_fs::restrict(staged.path())?;
    write_new_private_file(
        &staged.path().join(INTENT_FILE),
        &serde_json::to_vec(intent)?,
    )?;
    sync_directory(staged.path())?;
    #[cfg(target_os="linux")]
    fs::rename(staged.path(), entry_path)?;
    #[cfg(windows)]
    super::native_io::rename_no_replace(staged.path(),entry_path)?;
    sync_directory(entries_root)
}

#[cfg(target_os="linux")]
fn create_private_directory(path: &Path) -> Result<(), WorkspacePromotionReconciliationError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(WorkspacePromotionReconciliationError::UnsafeStateObject);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            if let Some(parent) = path.parent() {
                sync_directory(parent)?;
            }
        }
        Err(error) => return Err(error.into()),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    validate_private_directory(path)
}

#[cfg(target_os="linux")]
fn validate_private_directory(path: &Path) -> Result<(), WorkspacePromotionReconciliationError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(WorkspacePromotionReconciliationError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn open_private_lock(path: &Path) -> Result<File, WorkspacePromotionReconciliationError> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.nlink() != 1
                || metadata.permissions().mode() & 0o077 != 0 =>
        {
            return Err(WorkspacePromotionReconciliationError::UnsafeStateObject);
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let file = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(path)?;
            file.sync_all()?;
            if let Some(parent) = path.parent() {
                sync_directory(parent)?;
            }
        }
        Err(error) => return Err(error.into()),
    }
    Ok(OpenOptions::new().read(true).write(true).open(path)?)
}

fn write_new_private_file(
    path: &Path,
    bytes: &[u8],
) -> Result<(), WorkspacePromotionReconciliationError> {
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(WorkspacePromotionReconciliationError::RecordTooLarge);
    }
    #[cfg(target_os="linux")]
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    #[cfg(windows)]
    let mut file=super::native_io::create_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn write_record_once(
    path: &Path,
    bytes: &[u8],
) -> Result<(), WorkspacePromotionReconciliationError> {
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(WorkspacePromotionReconciliationError::RecordTooLarge);
    }
    let directory = path
        .parent()
        .ok_or(WorkspacePromotionReconciliationError::UnsafeStateObject)?;
    validate_private_directory(directory)?;
    if path.exists() {
        if read_record_bytes(path)? == bytes {
            return Ok(());
        }
        return Err(WorkspacePromotionReconciliationError::ChangedReplay);
    }
    let mut staged = NamedTempFile::new_in(directory)?;
    #[cfg(target_os="linux")]
    staged
        .as_file_mut()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    #[cfg(windows)]
    local_ai_host::private_fs::restrict(staged.path())?;
    staged.write_all(bytes)?;
    staged.as_file_mut().sync_all()?;
    staged.persist_noclobber(path).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            WorkspacePromotionReconciliationError::ChangedReplay
        } else {
            WorkspacePromotionReconciliationError::Io(error.error)
        }
    })?;
    sync_directory(directory)
}

fn load_record<T: DeserializeOwned>(
    path: &Path,
) -> Result<T, WorkspacePromotionReconciliationError> {
    load_record_optional(path)?.ok_or(WorkspacePromotionReconciliationError::IntegrityMismatch)
}

fn load_record_optional<T: DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, WorkspacePromotionReconciliationError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(serde_json::from_slice(&read_record_bytes(path)?)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os="linux")]
fn read_record_bytes(path: &Path) -> Result<Vec<u8>, WorkspacePromotionReconciliationError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > MAX_RECORD_BYTES
    {
        return Err(WorkspacePromotionReconciliationError::UnsafeStateObject);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    File::open(path)?
        .take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(WorkspacePromotionReconciliationError::RecordTooLarge);
    }
    Ok(bytes)
}

fn record_digest<T>(value: &T) -> Result<Sha256Digest, WorkspacePromotionReconciliationError>
where
    T: Clone + Serialize + ZeroIntegrity,
{
    let mut identity = value.clone();
    identity.zero_integrity();
    digest_json(&identity)
}

trait ZeroIntegrity {
    fn zero_integrity(&mut self);
}

impl ZeroIntegrity for WorkspacePromotionReconciliationIntent {
    fn zero_integrity(&mut self) {
        self.integrity_sha256 = zero_digest();
    }
}

impl ZeroIntegrity for DurablePromotionRecord {
    fn zero_integrity(&mut self) {
        self.integrity_sha256 = zero_digest();
    }
}

impl ZeroIntegrity for WorkspacePromotionReconciliationReceipt {
    fn zero_integrity(&mut self) {
        self.integrity_sha256 = zero_digest();
    }
}

fn digest_json(
    value: &impl Serialize,
) -> Result<Sha256Digest, WorkspacePromotionReconciliationError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

#[cfg(target_os="linux")]
fn sync_directory(path: &Path) -> Result<(), WorkspacePromotionReconciliationError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum WorkspacePromotionReconciliationError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Workflow(#[from] AgentWorkflowError),
    #[error(transparent)]
    Publication(#[from] WorkspacePublicationError),
    #[error(transparent)]
    Grant(#[from] WorkspaceGrantError),
    #[error(transparent)]
    Catalog(#[from] ProjectCatalogError),
    #[error("promotion reconciliation profile is invalid")]
    InvalidProfile,
    #[error("promotion reconciliation request is invalid")]
    InvalidRequest,
    #[error("promotion reconciliation state overlaps the owner workspace")]
    OverlappingState,
    #[error("promotion reconciliation state contains an unsafe object")]
    UnsafeStateObject,
    #[error("another promotion reconciler holds the state lock")]
    LockUnavailable,
    #[error("promotion reconciliation replay changed its exact request")]
    ChangedReplay,
    #[error("promotion reconciliation source grant does not match")]
    SourceGrantMismatch,
    #[error("promotion reconciliation publication does not match")]
    PromotionMismatch,
    #[error("promotion reconciliation catalog has no current snapshot")]
    CatalogMissingSnapshot,
    #[error("promotion reconciliation record is too large")]
    RecordTooLarge,
    #[error("promotion reconciliation record failed its integrity checks")]
    IntegrityMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_catalog_limits_fail_before_creating_durable_state() {
        let parent = tempfile::tempdir().expect("temporary reconciliation parent");
        let state_root = parent.path().join("state");
        let mut limits = ProjectIndexLimits::default();
        limits.max_instruction_bytes = limits.max_text_file_bytes.saturating_add(1);
        assert!(matches!(
            WorkspacePromotionReconciliationManager::open(
                WorkspacePromotionReconciliationProfile {
                    version: RECONCILIATION_VERSION,
                    state_root: state_root.clone(),
                    project_limits: limits,
                }
            ),
            Err(WorkspacePromotionReconciliationError::InvalidProfile)
        ));
        assert!(!state_root.exists());
    }

    #[test]
    fn one_state_root_has_one_reconciler_and_reopens_after_release() {
        let parent = tempfile::tempdir().expect("temporary reconciliation parent");
        let profile = WorkspacePromotionReconciliationProfile {
            version: RECONCILIATION_VERSION,
            state_root: parent.path().join("state"),
            project_limits: ProjectIndexLimits::default(),
        };
        let manager = WorkspacePromotionReconciliationManager::open(profile.clone())
            .expect("first reconciliation manager");
        assert!(matches!(
            WorkspacePromotionReconciliationManager::open(profile.clone()),
            Err(WorkspacePromotionReconciliationError::LockUnavailable)
        ));
        drop(manager);
        WorkspacePromotionReconciliationManager::open(profile)
            .expect("reopen reconciliation manager after lock release");
    }
}

#[cfg(windows)]
fn create_private_directory(path: &Path) -> Result<(), WorkspacePromotionReconciliationError> {
    super::native_io::create_directory(path)?;
    Ok(())
}
#[cfg(windows)]
fn validate_private_directory(path: &Path) -> Result<(), WorkspacePromotionReconciliationError> {
    super::native_io::directory(path)
        .map_err(|_| WorkspacePromotionReconciliationError::UnsafeStateObject)
}
#[cfg(windows)]
fn open_private_lock(path: &Path) -> Result<File, WorkspacePromotionReconciliationError> {
    Ok(super::native_io::lock_file(path)?)
}
#[cfg(windows)]
fn sync_directory(path: &Path) -> Result<(), WorkspacePromotionReconciliationError> {
    super::native_io::sync_directory(path)?;
    Ok(())
}
#[cfg(windows)]
fn read_record_bytes(path: &Path) -> Result<Vec<u8>, WorkspacePromotionReconciliationError> {
    let file = super::native_io::private_file(path)?;
    if file.metadata()?.len() > MAX_RECORD_BYTES {
        return Err(WorkspacePromotionReconciliationError::UnsafeStateObject);
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(WorkspacePromotionReconciliationError::RecordTooLarge);
    }
    Ok(bytes)
}
