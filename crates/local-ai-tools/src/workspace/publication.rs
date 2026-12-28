//! Durable publication of an exact accepted repository snapshot.
//!
//! Publication keeps three immutable records: an intent written before any
//! sibling staging path exists, a prepared record written after the postimage
//! is durable, and a receipt written after the exchange is observed. The old
//! live tree remains at the staging path as an exact rollback tree.

use crate::{
    NativeProjectFilesystem,
    repository::{capture_repository_snapshot, write_repository_snapshot},
};
use local_ai_controller::{RepositoryArtifact, RepositorySnapshot, RepositorySnapshotLimits};
use local_ai_core::{ActionId, CompletionCandidateId, Sha256Digest, WorkbenchId};
use local_ai_store::{EvidenceError, EvidenceStore};
#[cfg(target_os="linux")]
use rustix::fs::{CWD, FlockOperation, RenameFlags, flock, renameat_with};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};
#[cfg(target_os="linux")]
use std::os::unix::fs::{DirBuilderExt as _,MetadataExt as _,OpenOptionsExt as _,PermissionsExt as _};
use tempfile::{Builder, NamedTempFile};
use thiserror::Error;

#[cfg(windows)]
#[path="publication_security.rs"]
mod native_security;

const PUBLICATION_VERSION: u16 = 1;
const INTENT_FILE: &str = "intent.json";
const PREPARED_FILE: &str = "prepared.json";
const RECEIPT_FILE: &str = "receipt.json";
const LOCK_FILE: &str = "publication.lock";
const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePublicationProfile {
    pub version: u16,
    pub state_root: PathBuf,
    pub maximum_files: usize,
    pub maximum_entries: usize,
    pub maximum_file_bytes: u64,
    pub maximum_total_bytes: u64,
}

/// Rollback trees are never removed by publication itself. A later rollback
/// or retirement operation must carry a separate exact owner authorization.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRollbackPolicy {
    RetainUntilExplicitOwnerAction,
}

impl WorkspacePublicationProfile {
    const fn limits(&self) -> RepositorySnapshotLimits {
        RepositorySnapshotLimits {
            max_files: self.maximum_files,
            max_entries: self.maximum_entries,
            max_file_bytes: self.maximum_file_bytes,
            max_total_bytes: self.maximum_total_bytes,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePublicationRequest {
    pub publication_id: ActionId,
    pub workbench_id: WorkbenchId,
    pub completion_candidate_id: CompletionCandidateId,
    pub candidate_revision_sha256: Sha256Digest,
    pub verification_evidence_sha256: Sha256Digest,
    pub owner_approval_sha256: Sha256Digest,
    pub rollback_policy: WorkspaceRollbackPolicy,
    pub destination: PathBuf,
    pub prepared_at_ms: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePublicationSnapshotRef {
    pub snapshot_sha256: Sha256Digest,
    pub manifest_sha256: Sha256Digest,
    pub manifest_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePublicationIntent {
    pub version: u16,
    pub publication_id: ActionId,
    pub workbench_id: WorkbenchId,
    pub completion_candidate_id: CompletionCandidateId,
    pub candidate_revision_sha256: Sha256Digest,
    pub verification_evidence_sha256: Sha256Digest,
    pub owner_approval_sha256: Sha256Digest,
    pub rollback_policy: WorkspaceRollbackPolicy,
    pub destination: PathBuf,
    pub rollback_path: PathBuf,
    pub entry_path: PathBuf,
    pub destination_root_mode: u32,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub native_preimage_security_sha256:Option<Sha256Digest>,
    pub preimage: WorkspacePublicationSnapshotRef,
    pub postimage: WorkspacePublicationSnapshotRef,
    pub prepared_at_ms: i64,
    pub profile_sha256: Sha256Digest,
    destination_parent_identity: DirectoryIdentity,
    destination_identity: DirectoryIdentity,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePublicationPrepared {
    pub version: u16,
    pub publication_id: ActionId,
    pub intent_sha256: Sha256Digest,
    rollback_identity: DirectoryIdentity,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub native_postimage_security_sha256:Option<Sha256Digest>,
    pub prepared_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspacePublicationPreparation {
    pub intent: WorkspacePublicationIntent,
    pub prepared: WorkspacePublicationPrepared,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePublicationReceipt {
    pub version: u16,
    pub publication_id: ActionId,
    pub workbench_id: WorkbenchId,
    pub completion_candidate_id: CompletionCandidateId,
    pub candidate_revision_sha256: Sha256Digest,
    pub verification_evidence_sha256: Sha256Digest,
    pub owner_approval_sha256: Sha256Digest,
    pub rollback_policy: WorkspaceRollbackPolicy,
    pub destination: PathBuf,
    pub rollback_path: PathBuf,
    pub preimage: WorkspacePublicationSnapshotRef,
    pub postimage: WorkspacePublicationSnapshotRef,
    pub intent_sha256: Sha256Digest,
    pub prepared_sha256: Sha256Digest,
    pub reconciled_after_exchange: bool,
    /// Present only for native Windows publications, which are recoverable
    /// three-rename operations rather than a Linux atomic directory exchange.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub native_publication_method:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub native_preimage_security_sha256:Option<Sha256Digest>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub native_postimage_security_sha256:Option<Sha256Digest>,
    pub rollback_retained: bool,
    pub published_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotManifest {
    version: u16,
    snapshot_sha256: Sha256Digest,
    directories: BTreeMap<String, u32>,
    files: Vec<SnapshotManifestFile>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotManifestFile {
    path: String,
    content_sha256: Sha256Digest,
    bytes: u64,
    mode: u32,
    writable: bool,
}

pub struct WorkspacePublicationManager {
    profile: WorkspacePublicationProfile,
    profile_sha256: Sha256Digest,
    entries_root: PathBuf,
    _lock: File,
}

impl WorkspacePublicationManager {
    pub fn open(
        mut profile: WorkspacePublicationProfile,
    ) -> Result<Self, WorkspacePublicationError> {
        validate_profile(&profile)?;
        create_private_directory(&profile.state_root)?;
        profile.state_root = profile.state_root.canonicalize()?;
        validate_private_directory(&profile.state_root)?;
        let entries_root = profile.state_root.join("publications");
        create_private_directory(&entries_root)?;
        validate_private_directory(&entries_root)?;
        let lock_path = profile.state_root.join(LOCK_FILE);
        let lock = open_private_lock(&lock_path)?;
        #[cfg(target_os="linux")]
        let locked=flock(&lock,FlockOperation::NonBlockingLockExclusive).map_err(std::io::Error::from);
        #[cfg(windows)]
        let locked=lock.try_lock().map_err(std::io::Error::other);
        locked
            .map_err(|_| WorkspacePublicationError::LockUnavailable)?;
        let profile_sha256 = digest_json(&profile)?;
        Ok(Self {
            profile,
            profile_sha256,
            entries_root,
            _lock: lock,
        })
    }

    #[must_use]
    pub const fn profile(&self) -> &WorkspacePublicationProfile {
        &self.profile
    }

    #[must_use]
    pub const fn profile_sha256(&self) -> Sha256Digest {
        self.profile_sha256
    }

    /// Durably bind authority, exact pre/post images, and a deterministic
    /// sibling rollback path, then materialize and attest the postimage.
    pub fn prepare(
        &self,
        evidence: &EvidenceStore,
        request: &WorkspacePublicationRequest,
        preimage: &RepositorySnapshot,
        postimage: &RepositorySnapshot,
    ) -> Result<WorkspacePublicationPreparation, WorkspacePublicationError> {
        validate_request(request)?;
        verify_authority_evidence(evidence, request)?;
        validate_snapshot_objects(evidence, preimage)?;
        validate_snapshot_objects(evidence, postimage)?;
        let destination = validate_destination_spelling(&request.destination)?;
        validate_disjoint_root(&destination, &self.profile.state_root)?;
        validate_disjoint_root(&destination, evidence.root())?;
        let preimage_ref = retain_snapshot(evidence, preimage)?;
        let postimage_ref = retain_snapshot(evidence, postimage)?;
        let entry_path = self.entry_path(request.publication_id);

        if path_entry_exists(&entry_path)? {
            let intent = self.load_intent(evidence, request.publication_id)?;
            validate_replay(&intent, request, preimage_ref, postimage_ref, &destination)?;
            let prepared = self.ensure_prepared(evidence, &intent, preimage, postimage)?;
            return Ok(WorkspacePublicationPreparation { intent, prepared });
        }

        let destination_parent = destination
            .parent()
            .ok_or(WorkspacePublicationError::InvalidDestination)?;
        let destination_parent_identity = directory_identity(destination_parent)?;
        let destination_identity = directory_identity(&destination)?;
        let destination_root_mode = directory_mode(&destination)?;
        capture_exact_twice(&destination, evidence, preimage, &self.profile)?;
        #[cfg(windows)]
        let native_preimage_security_sha256=Some(native_security::capture(&destination,preimage,evidence)?);
        #[cfg(not(windows))]
        let native_preimage_security_sha256=None;
        if directory_identity(destination_parent)? != destination_parent_identity
            || directory_identity(&destination)? != destination_identity
            || directory_mode(&destination)? != destination_root_mode
        {
            return Err(WorkspacePublicationError::DestinationChanged);
        }
        let rollback_path = rollback_path(&destination, request.publication_id)?;
        if path_entry_exists(&rollback_path)? {
            return Err(WorkspacePublicationError::RollbackPathConflict);
        }
        let mut intent = WorkspacePublicationIntent {
            version: PUBLICATION_VERSION,
            publication_id: request.publication_id,
            workbench_id: request.workbench_id,
            completion_candidate_id: request.completion_candidate_id,
            candidate_revision_sha256: request.candidate_revision_sha256,
            verification_evidence_sha256: request.verification_evidence_sha256,
            owner_approval_sha256: request.owner_approval_sha256,
            rollback_policy: request.rollback_policy,
            destination,
            rollback_path,
            entry_path: entry_path.clone(),
            destination_root_mode,
            native_preimage_security_sha256,
            preimage: preimage_ref,
            postimage: postimage_ref,
            prepared_at_ms: request.prepared_at_ms,
            profile_sha256: self.profile_sha256,
            destination_parent_identity,
            destination_identity,
            integrity_sha256: zero_digest(),
        };
        intent.integrity_sha256 = record_digest(&intent)?;
        self.publish_intent_entry(&intent)?;
        let intent = self.load_intent(evidence, request.publication_id)?;
        let prepared = self.ensure_prepared(evidence, &intent, preimage, postimage)?;
        Ok(WorkspacePublicationPreparation { intent, prepared })
    }

    /// Finish or reconcile one exact prepared publication. If the exchange
    /// already happened before a crash, inode reversal prevents a second swap.
    pub fn publish(
        &self,
        evidence: &EvidenceStore,
        publication_id: ActionId,
        published_at_ms: i64,
    ) -> Result<WorkspacePublicationReceipt, WorkspacePublicationError> {
        if !publication_id.is_v7() || published_at_ms < 0 {
            return Err(WorkspacePublicationError::InvalidRequest);
        }
        let intent = self.load_intent(evidence, publication_id)?;
        let preimage = load_snapshot(evidence, intent.preimage, self.profile.limits())?;
        let postimage = load_snapshot(evidence, intent.postimage, self.profile.limits())?;
        if let Some(receipt) = Self::load_receipt_optional(&intent)? {
            self.verify_committed_state(evidence, &intent, &receipt, &preimage, &postimage)?;
            return Ok(receipt);
        }
        if published_at_ms < intent.prepared_at_ms {
            return Err(WorkspacePublicationError::InvalidRequest);
        }
        #[cfg(windows)]
        if path_entry_exists(&intent.entry_path.join(NATIVE_SWAP_FILE))? {
            let prepared=load_record::<WorkspacePublicationPrepared>(&intent.entry_path.join(PREPARED_FILE))?;
            validate_prepared_record(&intent,&prepared)?;
            native_swap(evidence,&intent,&prepared,&preimage,&postimage,&self.profile,None)?;
        }
        let prepared = self.ensure_prepared(evidence, &intent, &preimage, &postimage)?;
        let destination_identity = directory_identity(&intent.destination)?;
        let rollback_identity = directory_identity(&intent.rollback_path)?;
        let before_exchange = destination_identity == intent.destination_identity
            && rollback_identity == prepared.rollback_identity;
        let after_exchange = destination_identity == prepared.rollback_identity
            && rollback_identity == intent.destination_identity;
        let reconciled_after_exchange = if before_exchange {
            self.verify_prepared_state(evidence, &intent, &preimage, &postimage, &prepared)?;
            #[cfg(target_os="linux")]
            {
            let mut destination = NativeProjectFilesystem::open(
                &intent.destination,
                usize::try_from(self.profile.maximum_file_bytes)
                    .map_err(|_| WorkspacePublicationError::InvalidProfile)?,
                self.profile.maximum_entries,
            )?;
            let replacement = NativeProjectFilesystem::open(
                &intent.rollback_path,
                usize::try_from(self.profile.maximum_file_bytes)
                    .map_err(|_| WorkspacePublicationError::InvalidProfile)?,
                self.profile.maximum_entries,
            )?;
            destination.exchange_root(replacement)?;
            }
            #[cfg(windows)]
            native_swap(evidence,&intent,&prepared,&preimage,&postimage,&self.profile,None)?;
            false
        } else if after_exchange {
            true
        } else {
            return Err(WorkspacePublicationError::AmbiguousPublication);
        };
        verify_parent_identity(&intent)?;
        capture_exact_twice(&intent.destination, evidence, &postimage, &self.profile)?;
        capture_exact_twice(&intent.rollback_path, evidence, &preimage, &self.profile)?;
        if directory_identity(&intent.destination)? != prepared.rollback_identity
            || directory_identity(&intent.rollback_path)? != intent.destination_identity
            || directory_mode(&intent.destination)? != intent.destination_root_mode
            || directory_mode(&intent.rollback_path)? != intent.destination_root_mode
        {
            return Err(WorkspacePublicationError::AmbiguousPublication);
        }
        let intent_sha256 = digest_json(&intent)?;
        let prepared_sha256 = digest_json(&prepared)?;
        let mut receipt = WorkspacePublicationReceipt {
            version: PUBLICATION_VERSION,
            publication_id,
            workbench_id: intent.workbench_id,
            completion_candidate_id: intent.completion_candidate_id,
            candidate_revision_sha256: intent.candidate_revision_sha256,
            verification_evidence_sha256: intent.verification_evidence_sha256,
            owner_approval_sha256: intent.owner_approval_sha256,
            rollback_policy: intent.rollback_policy,
            destination: intent.destination.clone(),
            rollback_path: intent.rollback_path.clone(),
            preimage: intent.preimage,
            postimage: intent.postimage,
            intent_sha256,
            prepared_sha256,
            reconciled_after_exchange,
            native_publication_method:if cfg!(windows){Some("windows_same_volume_three_rename".into())}else{None},
            native_preimage_security_sha256:intent.native_preimage_security_sha256,
            native_postimage_security_sha256:prepared.native_postimage_security_sha256,
            rollback_retained: true,
            published_at_ms,
            integrity_sha256: zero_digest(),
        };
        receipt.integrity_sha256 = record_digest(&receipt)?;
        match write_record_once(
            &intent.entry_path.join(RECEIPT_FILE),
            &serde_json::to_vec(&receipt)?,
        ) {
            Ok(()) => Ok(receipt),
            Err(WorkspacePublicationError::RecordAlreadyExists) => {
                let stored = Self::load_receipt_optional(&intent)?
                    .ok_or(WorkspacePublicationError::IntegrityMismatch)?;
                self.verify_committed_state(evidence, &intent, &stored, &preimage, &postimage)?;
                Ok(stored)
            }
            Err(error) => Err(error),
        }
    }

    pub fn open_receipt(
        &self,
        evidence: &EvidenceStore,
        publication_id: ActionId,
    ) -> Result<WorkspacePublicationReceipt, WorkspacePublicationError> {
        let intent = self.load_intent(evidence, publication_id)?;
        let receipt = Self::load_receipt_optional(&intent)?
            .ok_or(WorkspacePublicationError::PublicationPending)?;
        let preimage = load_snapshot(evidence, intent.preimage, self.profile.limits())?;
        let postimage = load_snapshot(evidence, intent.postimage, self.profile.limits())?;
        self.verify_committed_state(evidence, &intent, &receipt, &preimage, &postimage)?;
        Ok(receipt)
    }

    /// Discover every durable intent that does not yet have a valid committed
    /// receipt. This lets a restarted application recover without an in-memory
    /// publication identifier.
    pub fn pending_publications(
        &self,
        evidence: &EvidenceStore,
    ) -> Result<Vec<WorkspacePublicationIntent>, WorkspacePublicationError> {
        validate_private_directory(&self.entries_root)?;
        let mut pending = Vec::new();
        for entry in fs::read_dir(&self.entries_root)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| WorkspacePublicationError::UnsafeStateObject)?;
            if name.starts_with(".publication-entry-") {
                if !file_type.is_dir() || file_type.is_symlink() {
                    return Err(WorkspacePublicationError::UnsafeStateObject);
                }
                validate_private_directory(&path)?;
                continue;
            }
            if !name.starts_with("publication-") || !file_type.is_dir() || file_type.is_symlink() {
                return Err(WorkspacePublicationError::UnsafeStateObject);
            }
            validate_private_directory(&path)?;
            let untrusted = load_record::<WorkspacePublicationIntent>(&path.join(INTENT_FILE))?;
            let intent = self.load_intent(evidence, untrusted.publication_id)?;
            if intent.entry_path != path {
                return Err(WorkspacePublicationError::IntegrityMismatch);
            }
            if Self::load_receipt_optional(&intent)?.is_none() {
                pending.push(intent);
            }
        }
        pending.sort_by_key(|intent| (intent.prepared_at_ms, intent.publication_id));
        Ok(pending)
    }

    fn ensure_prepared(
        &self,
        evidence: &EvidenceStore,
        intent: &WorkspacePublicationIntent,
        preimage: &RepositorySnapshot,
        postimage: &RepositorySnapshot,
    ) -> Result<WorkspacePublicationPrepared, WorkspacePublicationError> {
        if let Some(prepared) = load_record_optional::<WorkspacePublicationPrepared>(
            &intent.entry_path.join(PREPARED_FILE),
        )? {
            validate_prepared_record(intent, &prepared)?;
            self.verify_prepared_or_exchanged_state(
                evidence, intent, preimage, postimage, &prepared,
            )?;
            return Ok(prepared);
        }
        if path_entry_exists(&intent.entry_path.join(RECEIPT_FILE))? {
            return Err(WorkspacePublicationError::IntegrityMismatch);
        }
        verify_parent_identity(intent)?;
        if directory_identity(&intent.destination)? != intent.destination_identity
            || directory_mode(&intent.destination)? != intent.destination_root_mode
        {
            return Err(WorkspacePublicationError::DestinationChanged);
        }
        capture_exact_twice(&intent.destination, evidence, preimage, &self.profile)?;
        #[cfg(target_os="linux")]
        let rollback_identity = if path_entry_exists(&intent.rollback_path)? {
            if directory_mode(&intent.rollback_path)? != intent.destination_root_mode {
                return Err(WorkspacePublicationError::RollbackPathConflict);
            }
            capture_exact_twice(&intent.rollback_path, evidence, postimage, &self.profile)?;
            directory_identity(&intent.rollback_path)?
        } else {
            self.materialize_rollback(evidence, intent, preimage, postimage)?
        };
        #[cfg(windows)]
        let rollback_identity=native_security::prepare_postimage(intent,preimage,postimage,evidence,&self.profile)?;
        #[cfg(windows)]
        let native_postimage_security_sha256=Some(native_security::post_reference(intent,postimage,rollback_identity)?);
        #[cfg(not(windows))]
        let native_postimage_security_sha256=None;
        let mut prepared = WorkspacePublicationPrepared {
            version: PUBLICATION_VERSION,
            publication_id: intent.publication_id,
            intent_sha256: digest_json(intent)?,
            rollback_identity,
            native_postimage_security_sha256,
            prepared_at_ms: intent.prepared_at_ms,
            integrity_sha256: zero_digest(),
        };
        prepared.integrity_sha256 = record_digest(&prepared)?;
        match write_record_once(
            &intent.entry_path.join(PREPARED_FILE),
            &serde_json::to_vec(&prepared)?,
        ) {
            Ok(()) => Ok(prepared),
            Err(WorkspacePublicationError::RecordAlreadyExists) => {
                let stored = load_record::<WorkspacePublicationPrepared>(
                    &intent.entry_path.join(PREPARED_FILE),
                )?;
                validate_prepared_record(intent, &stored)?;
                Ok(stored)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(target_os="linux")]
    fn materialize_rollback(
        &self,
        evidence: &EvidenceStore,
        intent: &WorkspacePublicationIntent,
        preimage: &RepositorySnapshot,
        postimage: &RepositorySnapshot,
    ) -> Result<DirectoryIdentity, WorkspacePublicationError> {
        let parent = intent
            .destination
            .parent()
            .ok_or(WorkspacePublicationError::InvalidDestination)?;
        let staging = Builder::new()
            .prefix(".local-ai-publication-staging-")
            .tempdir_in(parent)?;
        #[cfg(target_os="linux")]
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(staging.path())?;
        write_repository_snapshot(staging.path(), postimage, evidence)?;
        #[cfg(target_os="linux")]
        fs::set_permissions(
            staging.path(),
            fs::Permissions::from_mode(intent.destination_root_mode),
        )?;
        sync_directory(staging.path())?;
        capture_exact_twice(staging.path(), evidence, postimage, &self.profile)?;
        verify_parent_identity(intent)?;
        if directory_identity(&intent.destination)? != intent.destination_identity
            || directory_mode(&intent.destination)? != intent.destination_root_mode
        {
            return Err(WorkspacePublicationError::DestinationChanged);
        }
        capture_exact_twice(&intent.destination, evidence, preimage, &self.profile)?;
        let staging_path = staging.path().to_path_buf();
        #[cfg(target_os="linux")]
        let publication=renameat_with(CWD,&staging_path,CWD,&intent.rollback_path,RenameFlags::NOREPLACE).map_err(std::io::Error::from);
        #[cfg(windows)]
        let publication=super::native_io::rename_no_replace(&staging_path,&intent.rollback_path);
        publication
        .map_err(|error| {
            let error = std::io::Error::from(error);
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                WorkspacePublicationError::RollbackPathConflict
            } else {
                WorkspacePublicationError::Io(error)
            }
        })?;
        let _ = staging.keep();
        sync_directory(parent)?;
        let identity = directory_identity(&intent.rollback_path)?;
        capture_exact_twice(&intent.rollback_path, evidence, postimage, &self.profile)?;
        Ok(identity)
    }

    fn verify_prepared_or_exchanged_state(
        &self,
        evidence: &EvidenceStore,
        intent: &WorkspacePublicationIntent,
        preimage: &RepositorySnapshot,
        postimage: &RepositorySnapshot,
        prepared: &WorkspacePublicationPrepared,
    ) -> Result<(), WorkspacePublicationError> {
        verify_parent_identity(intent)?;
        let destination_identity = directory_identity(&intent.destination)?;
        let rollback_identity = directory_identity(&intent.rollback_path)?;
        if destination_identity == intent.destination_identity
            && rollback_identity == prepared.rollback_identity
        {
            return self.verify_prepared_state(evidence, intent, preimage, postimage, prepared);
        }
        if destination_identity == prepared.rollback_identity
            && rollback_identity == intent.destination_identity
        {
            if directory_mode(&intent.destination)? != intent.destination_root_mode
                || directory_mode(&intent.rollback_path)? != intent.destination_root_mode
            {
                return Err(WorkspacePublicationError::AmbiguousPublication);
            }
            capture_exact_twice(&intent.destination, evidence, postimage, &self.profile)?;
            #[cfg(windows)]
            native_security::verify_pair(evidence,intent,prepared,preimage,postimage,&intent.rollback_path,&intent.destination)?;
            return capture_exact_twice(&intent.rollback_path, evidence, preimage, &self.profile);
        }
        Err(WorkspacePublicationError::AmbiguousPublication)
    }

    fn verify_prepared_state(
        &self,
        evidence: &EvidenceStore,
        intent: &WorkspacePublicationIntent,
        preimage: &RepositorySnapshot,
        postimage: &RepositorySnapshot,
        prepared: &WorkspacePublicationPrepared,
    ) -> Result<(), WorkspacePublicationError> {
        validate_prepared_record(intent, prepared)?;
        verify_parent_identity(intent)?;
        if directory_identity(&intent.destination)? != intent.destination_identity
            || directory_identity(&intent.rollback_path)? != prepared.rollback_identity
            || directory_mode(&intent.destination)? != intent.destination_root_mode
            || directory_mode(&intent.rollback_path)? != intent.destination_root_mode
        {
            return Err(WorkspacePublicationError::DestinationChanged);
        }
        capture_exact_twice(&intent.destination, evidence, preimage, &self.profile)?;
        #[cfg(windows)]
        native_security::verify_pair(evidence,intent,prepared,preimage,postimage,&intent.destination,&intent.rollback_path)?;
        capture_exact_twice(&intent.rollback_path, evidence, postimage, &self.profile)
    }

    fn verify_committed_state(
        &self,
        evidence: &EvidenceStore,
        intent: &WorkspacePublicationIntent,
        receipt: &WorkspacePublicationReceipt,
        preimage: &RepositorySnapshot,
        postimage: &RepositorySnapshot,
    ) -> Result<(), WorkspacePublicationError> {
        validate_receipt_record(intent, receipt)?;
        let prepared =
            load_record::<WorkspacePublicationPrepared>(&intent.entry_path.join(PREPARED_FILE))?;
        validate_prepared_record(intent, &prepared)?;
        if receipt.prepared_sha256 != digest_json(&prepared)?
            ||receipt.native_postimage_security_sha256!=prepared.native_postimage_security_sha256 {
            return Err(WorkspacePublicationError::IntegrityMismatch);
        }
        verify_parent_identity(intent)?;
        if directory_identity(&intent.destination)? != prepared.rollback_identity
            || directory_identity(&intent.rollback_path)? != intent.destination_identity
            || directory_mode(&intent.destination)? != intent.destination_root_mode
            || directory_mode(&intent.rollback_path)? != intent.destination_root_mode
        {
            return Err(WorkspacePublicationError::AmbiguousPublication);
        }
        capture_exact_twice(&intent.destination, evidence, postimage, &self.profile)?;
        #[cfg(windows)]
        native_security::verify_pair(evidence,intent,&prepared,preimage,postimage,&intent.rollback_path,&intent.destination)?;
        capture_exact_twice(&intent.rollback_path, evidence, preimage, &self.profile)
    }

    fn load_intent(
        &self,
        evidence: &EvidenceStore,
        publication_id: ActionId,
    ) -> Result<WorkspacePublicationIntent, WorkspacePublicationError> {
        let entry_path = self.entry_path(publication_id);
        validate_private_directory(&entry_path).map_err(|error| match error {
            WorkspacePublicationError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound => {
                WorkspacePublicationError::UnknownPublication
            }
            other => other,
        })?;
        let intent = load_record::<WorkspacePublicationIntent>(&entry_path.join(INTENT_FILE))?;
        if intent.version != PUBLICATION_VERSION
            || intent.publication_id != publication_id
            || intent.entry_path != entry_path
            || intent.profile_sha256 != self.profile_sha256
            || intent.integrity_sha256 != record_digest(&intent)?
            || intent.rollback_path != rollback_path(&intent.destination, publication_id)?
        {
            return Err(WorkspacePublicationError::IntegrityMismatch);
        }
        validate_disjoint_root(&intent.destination, &self.profile.state_root)?;
        validate_disjoint_root(&intent.destination, evidence.root())?;
        if validate_destination_spelling(&intent.destination)? != intent.destination {
            return Err(WorkspacePublicationError::IntegrityMismatch);
        }
        let request = WorkspacePublicationRequest {
            publication_id: intent.publication_id,
            workbench_id: intent.workbench_id,
            completion_candidate_id: intent.completion_candidate_id,
            candidate_revision_sha256: intent.candidate_revision_sha256,
            verification_evidence_sha256: intent.verification_evidence_sha256,
            owner_approval_sha256: intent.owner_approval_sha256,
            rollback_policy: intent.rollback_policy,
            destination: intent.destination.clone(),
            prepared_at_ms: intent.prepared_at_ms,
        };
        validate_request(&request)?;
        verify_authority_evidence(evidence, &request)?;
        let preimage = load_snapshot(evidence, intent.preimage, self.profile.limits())?;
        let postimage = load_snapshot(evidence, intent.postimage, self.profile.limits())?;
        validate_snapshot_objects(evidence, &preimage)?;
        validate_snapshot_objects(evidence, &postimage)?;
        Ok(intent)
    }

    fn load_receipt_optional(
        intent: &WorkspacePublicationIntent,
    ) -> Result<Option<WorkspacePublicationReceipt>, WorkspacePublicationError> {
        let receipt = load_record_optional::<WorkspacePublicationReceipt>(
            &intent.entry_path.join(RECEIPT_FILE),
        )?;
        if let Some(receipt) = &receipt {
            validate_receipt_record(intent, receipt)?;
        }
        Ok(receipt)
    }

    fn publish_intent_entry(
        &self,
        intent: &WorkspacePublicationIntent,
    ) -> Result<(), WorkspacePublicationError> {
        let staging = Builder::new()
            .prefix(".publication-entry-")
            .tempdir_in(&self.entries_root)?;
        #[cfg(target_os="linux")]
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(staging.path())?;
        write_new_private_file(
            &staging.path().join(INTENT_FILE),
            &serde_json::to_vec(intent)?,
        )?;
        sync_directory(staging.path())?;
        let staging_path = staging.path().to_path_buf();
        #[cfg(target_os="linux")]
        let publication=renameat_with(CWD,&staging_path,CWD,&intent.entry_path,RenameFlags::NOREPLACE).map_err(std::io::Error::from);
        #[cfg(windows)]
        let publication=super::native_io::rename_no_replace(&staging_path,&intent.entry_path);
        publication
        .map_err(|error| {
            let error = std::io::Error::from(error);
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                WorkspacePublicationError::RecordAlreadyExists
            } else {
                WorkspacePublicationError::Io(error)
            }
        })?;
        let _ = staging.keep();
        sync_directory(&self.entries_root)
    }

    fn entry_path(&self, publication_id: ActionId) -> PathBuf {
        self.entries_root
            .join(format!("publication-{publication_id}"))
    }
}

fn retain_snapshot(
    evidence: &EvidenceStore,
    snapshot: &RepositorySnapshot,
) -> Result<WorkspacePublicationSnapshotRef, WorkspacePublicationError> {
    let manifest = SnapshotManifest {
        version: PUBLICATION_VERSION,
        snapshot_sha256: snapshot.sha256(),
        directories: snapshot.directories().clone(),
        files: snapshot
            .files()
            .iter()
            .map(|file| SnapshotManifestFile {
                path: file.path.clone(),
                content_sha256: file.content_sha256,
                bytes: file.bytes,
                mode: file.mode,
                writable: file.writable,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&manifest)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
        return Err(WorkspacePublicationError::ManifestTooLarge);
    }
    let retained = evidence.put_bytes(&bytes)?;
    Ok(WorkspacePublicationSnapshotRef {
        snapshot_sha256: snapshot.sha256(),
        manifest_sha256: retained.sha256,
        manifest_bytes: retained.bytes,
    })
}

fn load_snapshot(
    evidence: &EvidenceStore,
    reference: WorkspacePublicationSnapshotRef,
    limits: RepositorySnapshotLimits,
) -> Result<RepositorySnapshot, WorkspacePublicationError> {
    if reference.snapshot_sha256 == zero_digest()
        || reference.manifest_sha256 == zero_digest()
        || reference.manifest_bytes == 0
        || reference.manifest_bytes > MAX_MANIFEST_BYTES
    {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    let bytes = evidence.read_verified(
        reference.manifest_sha256,
        reference.manifest_bytes,
        MAX_MANIFEST_BYTES,
    )?;
    let manifest: SnapshotManifest = serde_json::from_slice(&bytes)?;
    if manifest.version != PUBLICATION_VERSION
        || manifest.snapshot_sha256 != reference.snapshot_sha256
    {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    let files = manifest
        .files
        .into_iter()
        .map(|file| RepositoryArtifact {
            path: file.path,
            content_sha256: file.content_sha256,
            bytes: file.bytes,
            mode: file.mode,
            writable: file.writable,
        })
        .collect();
    let snapshot = RepositorySnapshot::new(files, manifest.directories, limits)?;
    if snapshot.sha256() != reference.snapshot_sha256 {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    Ok(snapshot)
}

fn validate_snapshot_objects(
    evidence: &EvidenceStore,
    snapshot: &RepositorySnapshot,
) -> Result<(), WorkspacePublicationError> {
    for file in snapshot.files() {
        let retained = evidence.verify(file.content_sha256)?;
        if retained.bytes != file.bytes {
            return Err(WorkspacePublicationError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn capture_exact_twice(
    root: &Path,
    evidence: &EvidenceStore,
    expected: &RepositorySnapshot,
    profile: &WorkspacePublicationProfile,
) -> Result<(), WorkspacePublicationError> {
    for _ in 0..2 {
        let filesystem = NativeProjectFilesystem::open_read_only(
            root,
            usize::try_from(profile.maximum_file_bytes)
                .map_err(|_| WorkspacePublicationError::InvalidProfile)?,
            profile.maximum_entries,
        )?;
        let writable = expected
            .files()
            .iter()
            .map(|file| (file.path.as_str(), file.writable))
            .collect::<BTreeMap<_, _>>();
        let observed =
            capture_repository_snapshot(&filesystem, evidence, profile.limits(), |path| {
                writable.get(path).copied().unwrap_or(false)
            })?;
        if &observed != expected {
            return Err(WorkspacePublicationError::SnapshotChanged);
        }
    }
    Ok(())
}

fn validate_replay(
    intent: &WorkspacePublicationIntent,
    request: &WorkspacePublicationRequest,
    preimage: WorkspacePublicationSnapshotRef,
    postimage: WorkspacePublicationSnapshotRef,
    destination: &Path,
) -> Result<(), WorkspacePublicationError> {
    if intent.publication_id != request.publication_id
        || intent.workbench_id != request.workbench_id
        || intent.completion_candidate_id != request.completion_candidate_id
        || intent.candidate_revision_sha256 != request.candidate_revision_sha256
        || intent.verification_evidence_sha256 != request.verification_evidence_sha256
        || intent.owner_approval_sha256 != request.owner_approval_sha256
        || intent.rollback_policy != request.rollback_policy
        || intent.destination != destination
        || intent.prepared_at_ms != request.prepared_at_ms
        || intent.preimage != preimage
        || intent.postimage != postimage
    {
        return Err(WorkspacePublicationError::ChangedReplay);
    }
    Ok(())
}

fn validate_prepared_record(
    intent: &WorkspacePublicationIntent,
    prepared: &WorkspacePublicationPrepared,
) -> Result<(), WorkspacePublicationError> {
    if prepared.version != PUBLICATION_VERSION
        || prepared.publication_id != intent.publication_id
        || prepared.intent_sha256 != digest_json(intent)?
        || prepared.prepared_at_ms != intent.prepared_at_ms
        || prepared.integrity_sha256 != record_digest(prepared)?
    {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    Ok(())
}

fn validate_receipt_record(
    intent: &WorkspacePublicationIntent,
    receipt: &WorkspacePublicationReceipt,
) -> Result<(), WorkspacePublicationError> {
    if receipt.version != PUBLICATION_VERSION
        || receipt.publication_id != intent.publication_id
        || receipt.workbench_id != intent.workbench_id
        || receipt.completion_candidate_id != intent.completion_candidate_id
        || receipt.candidate_revision_sha256 != intent.candidate_revision_sha256
        || receipt.verification_evidence_sha256 != intent.verification_evidence_sha256
        || receipt.owner_approval_sha256 != intent.owner_approval_sha256
        || receipt.rollback_policy != intent.rollback_policy
        || receipt.destination != intent.destination
        || receipt.rollback_path != intent.rollback_path
        ||receipt.native_preimage_security_sha256!=intent.native_preimage_security_sha256
        || receipt.preimage != intent.preimage
        || receipt.postimage != intent.postimage
        || receipt.intent_sha256 != digest_json(intent)?
        || !receipt.rollback_retained
        || receipt.published_at_ms < intent.prepared_at_ms
        || receipt.integrity_sha256 != record_digest(receipt)?
    {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    Ok(())
}

fn verify_authority_evidence(
    evidence: &EvidenceStore,
    request: &WorkspacePublicationRequest,
) -> Result<(), WorkspacePublicationError> {
    if request.verification_evidence_sha256 == zero_digest()
        || request.owner_approval_sha256 == zero_digest()
    {
        return Err(WorkspacePublicationError::InvalidRequest);
    }
    evidence.verify(request.verification_evidence_sha256)?;
    evidence.verify(request.owner_approval_sha256)?;
    Ok(())
}

fn validate_request(
    request: &WorkspacePublicationRequest,
) -> Result<(), WorkspacePublicationError> {
    if !request.publication_id.is_v7()
        || !request.workbench_id.is_v7()
        || !request.completion_candidate_id.is_v7()
        || request.candidate_revision_sha256 == zero_digest()
        || request.prepared_at_ms < 0
    {
        return Err(WorkspacePublicationError::InvalidRequest);
    }
    Ok(())
}

fn validate_profile(
    profile: &WorkspacePublicationProfile,
) -> Result<(), WorkspacePublicationError> {
    if profile.version != PUBLICATION_VERSION
        || !profile.state_root.is_absolute()
        || profile.state_root == Path::new("/")
        || usize::try_from(profile.maximum_file_bytes).is_err()
    {
        return Err(WorkspacePublicationError::InvalidProfile);
    }
    RepositorySnapshot::new(Vec::new(), BTreeMap::new(), profile.limits())?;
    Ok(())
}

#[cfg(target_os="linux")]
fn validate_destination_spelling(path: &Path) -> Result<PathBuf, WorkspacePublicationError> {
    if !path.is_absolute() || path == Path::new("/") {
        return Err(WorkspacePublicationError::InvalidDestination);
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(WorkspacePublicationError::InvalidDestination);
    }
    let canonical = path.canonicalize()?;
    if canonical != path {
        return Err(WorkspacePublicationError::InvalidDestination);
    }
    Ok(canonical)
}

fn rollback_path(
    destination: &Path,
    publication_id: ActionId,
) -> Result<PathBuf, WorkspacePublicationError> {
    let parent = destination
        .parent()
        .ok_or(WorkspacePublicationError::InvalidDestination)?;
    Ok(parent.join(format!(".local-ai-publication-{publication_id}")))
}

fn validate_disjoint_root(
    destination: &Path,
    other: &Path,
) -> Result<(), WorkspacePublicationError> {
    let other = other.canonicalize()?;
    if destination.starts_with(&other) || other.starts_with(destination) {
        return Err(WorkspacePublicationError::OverlappingState);
    }
    Ok(())
}

fn verify_parent_identity(
    intent: &WorkspacePublicationIntent,
) -> Result<(), WorkspacePublicationError> {
    let parent = intent
        .destination
        .parent()
        .ok_or(WorkspacePublicationError::InvalidDestination)?;
    if directory_identity(parent)? != intent.destination_parent_identity {
        return Err(WorkspacePublicationError::DestinationChanged);
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn directory_identity(path: &Path) -> Result<DirectoryIdentity, WorkspacePublicationError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(WorkspacePublicationError::InvalidDestination);
    }
    Ok(DirectoryIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

#[cfg(target_os="linux")]
fn directory_mode(path: &Path) -> Result<u32, WorkspacePublicationError> {
    let metadata = fs::symlink_metadata(path)?;
    let mode = metadata.mode() & 0o7777;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || mode & 0o7000 != 0 {
        return Err(WorkspacePublicationError::InvalidDestination);
    }
    Ok(mode)
}

#[cfg(target_os="linux")]
fn create_private_directory(path: &Path) -> Result<(), WorkspacePublicationError> {
    match fs::symlink_metadata(path) {
        Ok(_) => return validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut builder = fs::DirBuilder::new();
    match builder.mode(0o700).create(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                sync_directory(parent)?;
            }
            validate_private_directory(path)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_private_directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os="linux")]
fn validate_private_directory(path: &Path) -> Result<(), WorkspacePublicationError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(WorkspacePublicationError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn open_private_lock(path: &Path) -> Result<File, WorkspacePublicationError> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.nlink() != 1
                || metadata.mode() & 0o077 != 0 =>
        {
            return Err(WorkspacePublicationError::UnsafeStateObject);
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
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
        return Err(WorkspacePublicationError::UnsafeStateObject);
    }
    Ok(file)
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), WorkspacePublicationError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        return Err(WorkspacePublicationError::RecordTooLarge);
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

fn write_record_once(path: &Path, bytes: &[u8]) -> Result<(), WorkspacePublicationError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        return Err(WorkspacePublicationError::RecordTooLarge);
    }
    let directory = path
        .parent()
        .ok_or(WorkspacePublicationError::UnsafeStateObject)?;
    validate_private_directory(directory)?;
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
            WorkspacePublicationError::RecordAlreadyExists
        } else {
            WorkspacePublicationError::Io(error.error)
        }
    })?;
    sync_directory(directory)
}

fn load_record<T: DeserializeOwned>(path: &Path) -> Result<T, WorkspacePublicationError> {
    load_record_optional(path)?.ok_or(WorkspacePublicationError::IntegrityMismatch)
}

#[cfg(target_os="linux")]
fn load_record_optional<T: DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, WorkspacePublicationError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_RECORD_BYTES
    {
        return Err(WorkspacePublicationError::UnsafeStateObject);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    File::open(path)?
        .take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        return Err(WorkspacePublicationError::RecordTooLarge);
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn path_entry_exists(path: &Path) -> Result<bool, WorkspacePublicationError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn record_digest<T>(value: &T) -> Result<Sha256Digest, WorkspacePublicationError>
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

impl ZeroIntegrity for WorkspacePublicationIntent {
    fn zero_integrity(&mut self) {
        self.integrity_sha256 = zero_digest();
    }
}

impl ZeroIntegrity for WorkspacePublicationPrepared {
    fn zero_integrity(&mut self) {
        self.integrity_sha256 = zero_digest();
    }
}

impl ZeroIntegrity for WorkspacePublicationReceipt {
    fn zero_integrity(&mut self) {
        self.integrity_sha256 = zero_digest();
    }
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, WorkspacePublicationError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

#[cfg(target_os="linux")]
fn sync_directory(path: &Path) -> Result<(), WorkspacePublicationError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum WorkspacePublicationError {
    #[error("publication profile is invalid")]
    InvalidProfile,
    #[error("publication request is invalid")]
    InvalidRequest,
    #[error("publication destination must be an exact canonical directory")]
    InvalidDestination,
    #[error("publication state overlaps the destination")]
    OverlappingState,
    #[error("publication state contains an unsafe object")]
    UnsafeStateObject,
    #[error("another publication controller holds the state lock")]
    LockUnavailable,
    #[error("publication is unknown")]
    UnknownPublication,
    #[error("publication has not committed")]
    PublicationPending,
    #[error("publication replay changed its exact request or snapshots")]
    ChangedReplay,
    #[error("publication destination changed after preparation")]
    DestinationChanged,
    #[error("publication snapshot changed")]
    SnapshotChanged,
    #[error("publication rollback path already exists or differs")]
    RollbackPathConflict,
    #[error("publication state is ambiguous; do not retry the exchange")]
    AmbiguousPublication,
    #[error("publication record already exists")]
    RecordAlreadyExists,
    #[error("publication record integrity differs")]
    IntegrityMismatch,
    #[error("publication record exceeds its hard bound")]
    RecordTooLarge,
    #[error("publication manifest exceeds its hard bound")]
    ManifestTooLarge,
    #[error("publication snapshot is invalid: {0}")]
    Snapshot(#[from] local_ai_controller::RepositorySnapshotError),
    #[error("publication evidence failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("publication filesystem failed: {0}")]
    Filesystem(#[from] crate::FilesystemError),
    #[error("publication JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("publication I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(windows)]
fn directory_identity(path: &Path) -> Result<DirectoryIdentity, WorkspacePublicationError> {
    let state = local_ai_host::filesystem::Root::open(path)?.identity()?;
    Ok(DirectoryIdentity {
        device: state.device,
        inode: state.inode,
    })
}
#[cfg(windows)]
fn directory_mode(path: &Path) -> Result<u32, WorkspacePublicationError> {
    Ok(local_ai_host::filesystem::Root::open(path)?
        .identity()?
        .mode
        & 0o7777)
}
#[cfg(windows)]
fn create_private_directory(path: &Path) -> Result<(), WorkspacePublicationError> {
    super::native_io::create_directory(path)?;
    Ok(())
}
#[cfg(windows)]
fn validate_private_directory(path: &Path) -> Result<(), WorkspacePublicationError> {
    super::native_io::directory(path).map_err(|_| WorkspacePublicationError::UnsafeStateObject)
}
#[cfg(windows)]
fn open_private_lock(path: &Path) -> Result<File, WorkspacePublicationError> {
    Ok(super::native_io::lock_file(path)?)
}
#[cfg(windows)]
fn sync_directory(path: &Path) -> Result<(), WorkspacePublicationError> {
    super::native_io::sync_directory(path)?;
    Ok(())
}
#[cfg(windows)]
fn load_record_optional<T: DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, WorkspacePublicationError> {
    if !path_entry_exists(path)? {
        return Ok(None);
    }
    let file = super::native_io::private_file(path)?;
    if file.metadata()?.len() > MAX_RECORD_BYTES {
        return Err(WorkspacePublicationError::UnsafeStateObject);
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(WorkspacePublicationError::RecordTooLarge);
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}
#[cfg(windows)]
fn validate_destination_spelling(path: &Path) -> Result<PathBuf, WorkspacePublicationError> {
    if !path.is_absolute() {
        return Err(WorkspacePublicationError::InvalidDestination);
    }
    let parent = local_ai_host::filesystem::Root::open(
        path.parent()
            .ok_or(WorkspacePublicationError::InvalidDestination)?,
    )?;
    let canonical = parent.path().join(
        path.file_name()
            .ok_or(WorkspacePublicationError::InvalidDestination)?,
    );
    if canonical != path {
        return Err(WorkspacePublicationError::InvalidDestination);
    }
    if path_entry_exists(path)? {
        let observed = local_ai_host::filesystem::Root::open(path)?;
        if observed.path() != path {
            return Err(WorkspacePublicationError::InvalidDestination);
        }
    }
    Ok(canonical)
}

#[cfg(windows)]
const NATIVE_SWAP_FILE: &str = "windows-directory-swap.json";
#[cfg(windows)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct NativeSwapIntent {
    version: u16,
    publication_id: ActionId,
    intent_sha256: Sha256Digest,
    prepared_sha256: Sha256Digest,
    method: String,
    atomic_exchange: bool,
    temporary_old_path: PathBuf,
    old_identity: DirectoryIdentity,
    new_identity: DirectoryIdentity,
    integrity_sha256: Sha256Digest,
}
#[cfg(windows)]
impl ZeroIntegrity for NativeSwapIntent {
    fn zero_integrity(&mut self) {
        self.integrity_sha256 = zero_digest();
    }
}
#[cfg(windows)]
fn native_optional_identity(
    path: &Path,
) -> Result<Option<DirectoryIdentity>, WorkspacePublicationError> {
    if path_entry_exists(path)? {
        Ok(Some(directory_identity(path)?))
    } else {
        Ok(None)
    }
}
/// Recoverable Windows publication. Each same-volume rename is no-replace;
/// no path is deleted and the exact old image remains until explicit retention policy settles it.
#[cfg(windows)]
fn native_swap(
    evidence: &EvidenceStore,
    intent: &WorkspacePublicationIntent,
    prepared: &WorkspacePublicationPrepared,
    preimage: &RepositorySnapshot,
    postimage: &RepositorySnapshot,
    profile: &WorkspacePublicationProfile,
    stop_after: Option<u8>,
) -> Result<(), WorkspacePublicationError> {
    verify_parent_identity(intent)?;
    let parent = intent
        .destination
        .parent()
        .ok_or(WorkspacePublicationError::InvalidDestination)?;
    let _parent_custody = local_ai_host::filesystem::Root::open(parent)?;
    if intent.destination_identity.device != prepared.rollback_identity.device
        || intent.destination_parent_identity.device != intent.destination_identity.device
    {
        return Err(WorkspacePublicationError::AmbiguousPublication);
    }
    let mut expected = NativeSwapIntent {
        version: 1,
        publication_id: intent.publication_id,
        intent_sha256: digest_json(intent)?,
        prepared_sha256: digest_json(prepared)?,
        method: "windows_same_volume_three_rename".into(),
        atomic_exchange: false,
        temporary_old_path: parent.join(format!(".local-ai-swap-old-{}", intent.publication_id)),
        old_identity: intent.destination_identity,
        new_identity: prepared.rollback_identity,
        integrity_sha256: zero_digest(),
    };
    expected.integrity_sha256 = record_digest(&expected)?;
    let record_path = intent.entry_path.join(NATIVE_SWAP_FILE);
    if let Some(stored) = load_record_optional::<NativeSwapIntent>(&record_path)? {
        if stored != expected || stored.integrity_sha256 != record_digest(&stored)? {
            return Err(WorkspacePublicationError::IntegrityMismatch);
        }
    } else {
        if path_entry_exists(&expected.temporary_old_path)? {
            return Err(WorkspacePublicationError::AmbiguousPublication);
        }
        write_record_once(&record_path, &serde_json::to_vec(&expected)?)?;
    }
    if stop_after == Some(0) {
        return Err(WorkspacePublicationError::PublicationPending);
    }
    loop {
        verify_parent_identity(intent)?;
        let live = native_optional_identity(&intent.destination)?;
        let staged = native_optional_identity(&intent.rollback_path)?;
        let parked = native_optional_identity(&expected.temporary_old_path)?;
        let step = if live == Some(expected.old_identity)
            && staged == Some(expected.new_identity)
            && parked.is_none()
        {
            capture_exact_twice(&intent.destination, evidence, preimage, profile)?;
            capture_exact_twice(&intent.rollback_path, evidence, postimage, profile)?;
            native_security::verify_pair(evidence,intent,prepared,preimage,postimage,&intent.destination,&intent.rollback_path)?;
            super::native_io::rename_no_replace(&intent.destination, &expected.temporary_old_path)
                .map_err(|_| WorkspacePublicationError::AmbiguousPublication)?;
            1
        } else if live.is_none()
            && staged == Some(expected.new_identity)
            && parked == Some(expected.old_identity)
        {
            capture_exact_twice(&expected.temporary_old_path, evidence, preimage, profile)?;
            capture_exact_twice(&intent.rollback_path, evidence, postimage, profile)?;
            native_security::verify_pair(evidence,intent,prepared,preimage,postimage,&expected.temporary_old_path,&intent.rollback_path)?;
            super::native_io::rename_no_replace(&intent.rollback_path, &intent.destination)
                .map_err(|_| WorkspacePublicationError::AmbiguousPublication)?;
            2
        } else if live == Some(expected.new_identity)
            && staged.is_none()
            && parked == Some(expected.old_identity)
        {
            capture_exact_twice(&intent.destination, evidence, postimage, profile)?;
            capture_exact_twice(&expected.temporary_old_path, evidence, preimage, profile)?;
            native_security::verify_pair(evidence,intent,prepared,preimage,postimage,&expected.temporary_old_path,&intent.destination)?;
            super::native_io::rename_no_replace(
                &expected.temporary_old_path,
                &intent.rollback_path,
            )
            .map_err(|_| WorkspacePublicationError::AmbiguousPublication)?;
            3
        } else if live == Some(expected.new_identity)
            && staged == Some(expected.old_identity)
            && parked.is_none()
        {
            capture_exact_twice(&intent.destination, evidence, postimage, profile)?;
            capture_exact_twice(&intent.rollback_path, evidence, preimage, profile)?;
            native_security::verify_pair(evidence,intent,prepared,preimage,postimage,&intent.rollback_path,&intent.destination)?;
            return Ok(());
        } else {
            return Err(WorkspacePublicationError::AmbiguousPublication);
        };
        sync_directory(parent)?;
        if stop_after == Some(step) {
            return Err(WorkspacePublicationError::PublicationPending);
        }
    }
}

#[cfg(all(test, windows))]
mod native_tests {
    use super::*;
    struct Fixture {
        root: tempfile::TempDir,
        evidence: EvidenceStore,
        profile: WorkspacePublicationProfile,
        request: WorkspacePublicationRequest,
        preimage: RepositorySnapshot,
        postimage: RepositorySnapshot,
    }
    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let destination = root.path().join("owner project Ω");
            let candidate = root.path().join("accepted");
            super::super::native_io::create_directory(&destination).unwrap();
            super::super::native_io::create_directory(&candidate).unwrap();
            fs::write(destination.join("value.txt"), b"old image").unwrap();
            fs::write(candidate.join("value.txt"), b"new image").unwrap();
            let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
            let profile = WorkspacePublicationProfile {
                version: 1,
                state_root: root.path().join("state"),
                maximum_files: 16,
                maximum_entries: 32,
                maximum_file_bytes: 1024 * 1024,
                maximum_total_bytes: 2 * 1024 * 1024,
            };
            let capture = |p: &Path| {
                let filesystem =
                    NativeProjectFilesystem::open_read_only(p, 1024 * 1024, 32).unwrap();
                capture_repository_snapshot(&filesystem, &evidence, profile.limits(), |_| true)
                    .unwrap()
            };
            let preimage = capture(&destination);
            let postimage = capture(&candidate);
            let request = WorkspacePublicationRequest {
                publication_id: ActionId::new(),
                workbench_id: WorkbenchId::new(),
                completion_candidate_id: CompletionCandidateId::new(),
                candidate_revision_sha256: Sha256Digest::hash(b"candidate"),
                verification_evidence_sha256: evidence
                    .put_bytes(b"component verifier")
                    .unwrap()
                    .sha256,
                owner_approval_sha256: evidence
                    .put_bytes(b"explicit component owner approval")
                    .unwrap()
                    .sha256,
                rollback_policy: WorkspaceRollbackPolicy::RetainUntilExplicitOwnerAction,
                destination: destination.canonicalize().unwrap(),
                prepared_at_ms: 1,
            };
            Self {
                root,
                evidence,
                profile,
                request,
                preimage,
                postimage,
            }
        }
        fn manager(&self) -> WorkspacePublicationManager {
            WorkspacePublicationManager::open(self.profile.clone()).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_WORKSPACE_EVIDENCE_ROOT") {
                fn copy(source: &Path, target: &Path) -> std::io::Result<()> {
                    fs::create_dir(target)?;
                    for e in fs::read_dir(source)? {
                        let e = e?;
                        let dest = target.join(e.file_name());
                        if e.file_type()?.is_dir() {
                            copy(&e.path(), &dest)?;
                        } else if e.file_type()?.is_file() {
                            fs::copy(e.path(), dest)?;
                        }
                    }
                    Ok(())
                }
                let dest = PathBuf::from(parent).join(format!(
                    "native-publication-{}",
                    self.request.publication_id
                ));
                if let Err(e) = copy(self.root.path(), &dest) {
                    assert!(
                        std::thread::panicking(),
                        "Could not retain native publication evidence: {e}"
                    );
                }
            }
        }
    }
    #[test]
    fn native_directory_publication_reconciles_every_rename_and_receipt_boundary() {
        for boundary in 0..=4u8 {
            let f = Fixture::new();
            let manager = f.manager();
            let prepared = manager
                .prepare(&f.evidence, &f.request, &f.preimage, &f.postimage)
                .unwrap();
            fs::write(f.root.path().join("fixture.json"),serde_json::to_vec_pretty(&serde_json::json!({"scope":"native directory publication component",
                "boundary":boundary,"request":f.request,"profile":manager.profile,"preparation":prepared.intent,
                "inference_started":false,"installed_state_changed":false})).unwrap()).unwrap();
            if boundary < 4 {
                assert!(matches!(
                    native_swap(
                        &f.evidence,
                        &prepared.intent,
                        &prepared.prepared,
                        &f.preimage,
                        &f.postimage,
                        &manager.profile,
                        Some(boundary)
                    ),
                    Err(WorkspacePublicationError::PublicationPending)
                ));
            } else {
                manager
                    .publish(&f.evidence, f.request.publication_id, 2)
                    .unwrap();
            }
            drop(manager);
            let manager = f.manager();
            let receipt = manager
                .publish(&f.evidence, f.request.publication_id, 3)
                .unwrap();
            assert_eq!(
                receipt.native_publication_method.as_deref(),
                Some("windows_same_volume_three_rename")
            );
            assert_eq!(
                fs::read(receipt.destination.join("value.txt")).unwrap(),
                b"new image"
            );
            assert_eq!(
                fs::read(receipt.rollback_path.join("value.txt")).unwrap(),
                b"old image"
            );
            assert!(receipt.rollback_retained);
            assert_eq!(
                manager
                    .publish(&f.evidence, f.request.publication_id, 4)
                    .unwrap(),
                receipt
            );
            fs::write(
                f.root.path().join("verified-receipt.json"),
                serde_json::to_vec_pretty(&receipt).unwrap(),
            )
            .unwrap();
        }
    }
    #[test]
    fn native_directory_publication_preserves_unexpected_owner_path_and_both_images() {
        let f = Fixture::new();
        let manager = f.manager();
        let prepared = manager
            .prepare(&f.evidence, &f.request, &f.preimage, &f.postimage)
            .unwrap();
        assert!(matches!(
            native_swap(
                &f.evidence,
                &prepared.intent,
                &prepared.prepared,
                &f.preimage,
                &f.postimage,
                &manager.profile,
                Some(1)
            ),
            Err(WorkspacePublicationError::PublicationPending)
        ));
        super::super::native_io::create_directory(&f.request.destination).unwrap();
        fs::write(f.request.destination.join("owner.txt"), b"do not touch").unwrap();
        let parked =
            load_record::<NativeSwapIntent>(&prepared.intent.entry_path.join(NATIVE_SWAP_FILE))
                .unwrap()
                .temporary_old_path;
        assert!(matches!(
            manager.publish(&f.evidence, f.request.publication_id, 3),
            Err(WorkspacePublicationError::AmbiguousPublication)
        ));
        assert_eq!(
            fs::read(f.request.destination.join("owner.txt")).unwrap(),
            b"do not touch"
        );
        assert_eq!(fs::read(parked.join("value.txt")).unwrap(), b"old image");
        assert_eq!(
            fs::read(prepared.intent.rollback_path.join("value.txt")).unwrap(),
            b"new image"
        );
        assert!(!prepared.intent.entry_path.join(RECEIPT_FILE).exists());
    }
    fn native_descriptor(path: &Path) -> Vec<u8> {
        let file = local_ai_host::private_fs::open_security_file(path, false).unwrap();
        local_ai_host::private_fs::capture_security_descriptor(&file).unwrap()
    }
    fn native_set_test_dacl(path: &Path, aces: &str) {
        use std::os::windows::process::CommandExt;
        let original = String::from_utf8(native_descriptor(path)).unwrap();
        let prefix = original.split_once("D:").unwrap().0;
        let requested = format!("{prefix}D:P{aces}");
        // Synthetic fixture setup, not restoration: Windows may add native
        // inheritance control flags when constructing an ACL. Capture that
        // real descriptor as the oracle; production restoration still requires
        // byte-exact readback of captured opaque descriptors.
        let powershell = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32/WindowsPowerShell/v1.0/powershell.exe");
        let output = std::process::Command::new(powershell)
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='Stop'; $p=$env:LOCAL_AI_ACL_FIXTURE_PATH; if ([IO.Directory]::Exists($p)) { $acl=[IO.Directory]::GetAccessControl($p); $acl.SetSecurityDescriptorSddlForm($env:LOCAL_AI_ACL_FIXTURE_SDDL,[Security.AccessControl.AccessControlSections]::Access); [IO.Directory]::SetAccessControl($p,$acl) } else { $acl=[IO.File]::GetAccessControl($p); $acl.SetSecurityDescriptorSddlForm($env:LOCAL_AI_ACL_FIXTURE_SDDL,[Security.AccessControl.AccessControlSections]::Access); [IO.File]::SetAccessControl($p,$acl) }"])
            .env("LOCAL_AI_ACL_FIXTURE_PATH", local_ai_host::shell_path(path).unwrap())
            .env("LOCAL_AI_ACL_FIXTURE_SDDL", &requested)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert!(output.status.success(), "Native fixture ACL setup failed for {}: {}", path.display(), String::from_utf8_lossy(&output.stderr));
        let actual = String::from_utf8(native_descriptor(path)).unwrap();
        assert_eq!(actual.split_once("D:").unwrap().0, prefix);
        assert!(actual.split_once("D:").unwrap().1.starts_with('P'), "Fixture DACL must be protected: {actual}");
        assert_eq!(actual.split_once('(').unwrap().1, requested.split_once('(').unwrap().1, "Fixture ACEs must match exactly");
        if let Some(root) = std::env::var_os("LOCAL_AI_NATIVE_WORKSPACE_EVIDENCE_ROOT") {
            fs::write(std::path::PathBuf::from(root).join(format!("native-acl-setup-{}.json", Sha256Digest::hash(path.to_string_lossy().as_bytes()))),
                serde_json::to_vec_pretty(&serde_json::json!({"path":path,"requested":requested,"captured":actual,"protected":true,"aces_exact":true})).unwrap()).unwrap();
        }
    }
    fn native_restore_fixture(path: &Path, expected: &[u8]) {
        let file = local_ai_host::private_fs::open_security_file(path, true).unwrap();
        let result = local_ai_host::private_fs::apply_security_descriptor(&file, expected);
        let actual = local_ai_host::private_fs::capture_security_descriptor(&file).unwrap();
        if let Some(root) = std::env::var_os("LOCAL_AI_NATIVE_WORKSPACE_EVIDENCE_ROOT") {
            fs::write(std::path::PathBuf::from(root).join(format!("native-acl-restore-{}.json", Sha256Digest::hash(path.to_string_lossy().as_bytes()))),
                serde_json::to_vec_pretty(&serde_json::json!({"path":path,"expected":String::from_utf8_lossy(expected),"actual":String::from_utf8_lossy(&actual),"error":result.as_ref().err().map(ToString::to_string),"exact":actual==expected})).unwrap()).unwrap();
        }
        result.unwrap();
        assert_eq!(actual, expected);
    }
    fn native_snapshot(path: &Path, f: &Fixture) -> RepositorySnapshot {
        capture_repository_snapshot(
            &NativeProjectFilesystem::open_read_only(path, 1024 * 1024, 32).unwrap(),
            &f.evidence,
            f.profile.limits(),
            |_| true,
        )
        .unwrap()
    }
    #[test]
    fn native_publication_preserves_existing_acls_and_inherits_new_paths_from_correct_parent() {
        let mut f = Fixture::new();
        let live = &f.request.destination;
        let candidate = f.root.path().join("accepted");
        fs::create_dir(live.join("src")).unwrap();
        fs::write(live.join("src/retained.txt"), b"old retained").unwrap();
        fs::create_dir(candidate.join("src")).unwrap();
        fs::write(candidate.join("src/retained.txt"), b"new retained").unwrap();
        fs::write(candidate.join("fresh.txt"), b"new root child").unwrap();
        fs::write(candidate.join("src/fresh.txt"), b"new nested child").unwrap();
        let sid = local_ai_host::private_fs::current_user_sid().unwrap();
        native_set_test_dacl(live, "(A;OICI;FA;;;WD)");
        native_set_test_dacl(
            &live.join("src"),
            &format!("(A;OICI;FR;;;WD)(A;OICI;FA;;;{sid})"),
        );
        native_set_test_dacl(
            &live.join("src/retained.txt"),
            &format!("(A;;FR;;;WD)(A;;FA;;;{sid})"),
        );
        let originals = [".", "value.txt", "src", "src/retained.txt"]
            .into_iter()
            .map(|p| {
                (
                    p.to_owned(),
                    native_descriptor(&if p == "." { live.clone() } else { live.join(p) }),
                )
            })
            .collect::<BTreeMap<_, _>>();
        // Separate synthetic oracle, never probe the live project to discover
        // a new child's permissions. Match real normal Windows creation.
        let oracle = f.root.path().join("inheritance oracle");
        fs::create_dir(&oracle).unwrap();
        native_restore_fixture(&oracle, &originals["."]);
        fs::create_dir(oracle.join("src")).unwrap();
        native_restore_fixture(&oracle.join("src"), &originals["src"]);
        fs::write(oracle.join("fresh.txt"), b"oracle").unwrap();
        fs::write(oracle.join("src/fresh.txt"), b"oracle").unwrap();
        let root_child = native_descriptor(&oracle.join("fresh.txt"));
        let nested_child = native_descriptor(&oracle.join("src/fresh.txt"));
        assert_ne!(root_child, nested_child);
        f.preimage = native_snapshot(live, &f);
        f.postimage = native_snapshot(&candidate, &f);
        let manager = f.manager();
        let preparation = manager
            .prepare(&f.evidence, &f.request, &f.preimage, &f.postimage)
            .unwrap();
        let receipt = manager
            .publish(&f.evidence, f.request.publication_id, 2)
            .unwrap();
        assert_eq!(
            receipt.native_preimage_security_sha256,
            preparation.intent.native_preimage_security_sha256
        );
        assert_eq!(
            receipt.native_postimage_security_sha256,
            preparation.prepared.native_postimage_security_sha256
        );
        assert!(
            receipt.native_preimage_security_sha256.is_some()
                && receipt.native_postimage_security_sha256.is_some()
        );
        for (path, expected) in &originals {
            let published = if path == "." {
                receipt.destination.clone()
            } else {
                receipt.destination.join(path)
            };
            let rolled_back = if path == "." {
                receipt.rollback_path.clone()
            } else {
                receipt.rollback_path.join(path)
            };
            assert_eq!(&native_descriptor(&published), expected);
            assert_eq!(&native_descriptor(&rolled_back), expected);
        }
        assert_eq!(
            native_descriptor(&receipt.destination.join("fresh.txt")),
            root_child
        );
        assert_eq!(
            native_descriptor(&receipt.destination.join("src/fresh.txt")),
            nested_child
        );
        assert_eq!(
            fs::read(receipt.destination.join("src/retained.txt")).unwrap(),
            b"new retained"
        );
        assert_eq!(
            manager
                .open_receipt(&f.evidence, f.request.publication_id)
                .unwrap(),
            receipt
        );
        for (path, bytes) in originals {
            fs::write(
                f.root.path().join(format!(
                    "original-{}.sddl",
                    path.replace('/', "_").replace('.', "root")
                )),
                bytes,
            )
            .unwrap();
        }
        fs::write(f.root.path().join("expected-root-child.sddl"), root_child).unwrap();
        fs::write(
            f.root.path().join("expected-nested-child.sddl"),
            nested_child,
        )
        .unwrap();
        fs::write(
            f.root.path().join("verified-receipt.json"),
            serde_json::to_vec_pretty(&receipt).unwrap(),
        )
        .unwrap();
    }
    #[test]
    fn native_permission_restoration_failure_never_alters_original_project() {
        let f = Fixture::new();
        let stage = f.root.path().join("denied staging");
        super::super::native_io::create_directory(&stage).unwrap();
        let before = native_descriptor(&f.request.destination);
        let bytes = fs::read(f.request.destination.join("value.txt")).unwrap();
        let pre_security =
            native_security::capture(&f.request.destination, &f.preimage, &f.evidence).unwrap();
        native_set_test_dacl(&stage, "(A;;FR;;;WD)");
        let attempted = native_security::materialize(
            &stage,
            &f.preimage,
            &f.postimage,
            &f.evidence,
            pre_security,
            &f.profile,
        );
        assert!(attempted.is_err());
        assert_eq!(native_descriptor(&f.request.destination), before);
        assert_eq!(
            fs::read(f.request.destination.join("value.txt")).unwrap(),
            bytes
        );
        assert!(
            !rollback_path(&f.request.destination, f.request.publication_id)
                .unwrap()
                .exists()
        );
        fs::write(f.root.path().join("permission-failure-proof.json"),serde_json::to_vec_pretty(&serde_json::json!({"error":attempted.err().unwrap().to_string(),
            "original_security_sha256":Sha256Digest::hash(&before),"original_content_sha256":Sha256Digest::hash(&bytes),"original_unchanged":true,"live_publication_started":false})).unwrap()).unwrap();
        // Restore only this synthetic denied staging directory for TempDir's
        // cleanup. The owner project and its permissions remain untouched.
        local_ai_host::private_fs::restrict(&stage).unwrap();
    }
}
