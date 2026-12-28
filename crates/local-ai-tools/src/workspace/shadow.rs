use local_ai_controller::{RepositorySnapshot, RepositorySnapshotLimits};
use local_ai_core::{
    ActionId, AttachmentId, ConversationId, OwnerId, ProfileId, ProjectId, Sha256Digest,
    WorkspaceGrantId,
};
use local_ai_project::{
    ProjectCatalog, ProjectCatalogError, ProjectFile, WorkspaceGrantError, WorkspaceGrantStore,
};
#[cfg(target_os="linux")]
use rustix::fs::{CWD, RenameFlags, renameat_with};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Component, Path, PathBuf},
};
#[cfg(target_os="linux")]
use std::os::unix::fs::{DirBuilderExt as _,MetadataExt as _,OpenOptionsExt as _,PermissionsExt as _};
use thiserror::Error;

const RECEIPT_FILE: &str = "receipt.json";
const WORKSPACE_DIRECTORY: &str = "workspace";
const MAX_RECEIPT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_HARD_FILES: usize = 100_000;
const MAX_HARD_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_HARD_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;

#[allow(clippy::trivially_copy_pass_by_ref)] // Serde skip predicates receive field references.
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Repository-control metadata is controller-owned state, not project code.
/// Keep it out of the mutable model workspace while preserving it atomically
/// in the owner publication image.
pub(crate) fn is_controller_metadata_path(path: &str) -> bool {
    matches!(path.split('/').next(), Some(".git" | ".hg" | ".svn"))
}

fn repository_snapshot_limits(profile: &ShadowWorkspaceProfile) -> RepositorySnapshotLimits {
    RepositorySnapshotLimits {
        max_files: profile.maximum_files,
        max_entries: profile.maximum_files.saturating_mul(2),
        max_file_bytes: profile.maximum_file_bytes,
        max_total_bytes: profile.maximum_total_bytes,
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowWorkspaceProfile {
    /// Version 1 retains historical filtered-index intake; version 2 preserves
    /// complete regular-file input, including original directories and modes.
    pub version: u16,
    pub state_root: PathBuf,
    pub maximum_files: usize,
    pub maximum_file_bytes: u64,
    pub maximum_total_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum ShadowCandidateSource {
    DirectoryGrant {
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
        project_id: ProjectId,
        canonical_root: PathBuf,
        snapshot_sha256: Sha256Digest,
        workspace_revision: Sha256Digest,
        manifest_sha256: Sha256Digest,
        exclusion_manifest_sha256: Sha256Digest,
        exclusion_count: usize,
    },
    Attachment {
        attachment_id: AttachmentId,
        object_sha256: Sha256Digest,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowCandidateFile {
    pub path: String,
    pub size_bytes: u64,
    pub content_sha256: Sha256Digest,
    pub source_mode: u32,
    pub candidate_mode: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowCandidateReceipt {
    pub version: u16,
    pub candidate_id: ActionId,
    pub source: ShadowCandidateSource,
    pub entry_path: PathBuf,
    pub workspace_path: PathBuf,
    pub files: Vec<ShadowCandidateFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directories: Option<BTreeMap<String, u32>>,
    /// Controller/VCS metadata is retained for source identity and promotion,
    /// but is never copied into the model-editable candidate workspace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_files: Vec<ShadowCandidateFile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub protected_directories: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub protected_total_bytes: u64,
    pub total_bytes: u64,
    pub candidate_manifest_sha256: Sha256Digest,
    pub candidate_revision_sha256: Sha256Digest,
    pub profile_sha256: Sha256Digest,
    pub owner_content_mutated: bool,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

impl ShadowCandidateReceipt {
    /// Verify the retained initial content identity without reading mutable
    /// candidate files. Live workspace authority is checked separately.
    pub fn verify_source_identity(&self) -> Result<(), ShadowWorkspaceError> {
        if receipt_digest(self)? != self.integrity_sha256
            || candidate_manifest(&self.files, self.directories.as_ref())?
                != self.candidate_manifest_sha256
            || digest_json(&(
                self.version,
                self.candidate_id,
                &self.source,
                self.candidate_manifest_sha256,
            ))? != self.candidate_revision_sha256
        {
            return Err(ShadowWorkspaceError::ReceiptMismatch);
        }
        Ok(())
    }
}

pub struct ShadowWorkspaceManager {
    profile: ShadowWorkspaceProfile,
    profile_sha256: Sha256Digest,
    entries_root: PathBuf,
}

impl ShadowWorkspaceManager {
    pub fn open(mut profile: ShadowWorkspaceProfile) -> Result<Self, ShadowWorkspaceError> {
        validate_profile(&profile)?;
        create_private_directory(&profile.state_root)?;
        profile.state_root = profile.state_root.canonicalize()?;
        validate_private_directory(&profile.state_root)?;
        let entries_root = profile.state_root.join("candidates");
        create_private_directory(&entries_root)?;
        validate_private_directory(&entries_root)?;
        let profile_sha256 = digest_json(&profile)?;
        Ok(Self {
            profile,
            profile_sha256,
            entries_root,
        })
    }

    #[must_use]
    pub const fn profile(&self) -> &ShadowWorkspaceProfile {
        &self.profile
    }

    #[must_use]
    pub const fn profile_sha256(&self) -> Sha256Digest {
        self.profile_sha256
    }

    /// Materialize the exact current authorized directory snapshot outside
    /// the owner directory. Authority is checked both before and after copy.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One source-authority/copy/recheck/publication boundary.
    pub fn create_from_directory_grant(
        &self,
        grants: &WorkspaceGrantStore,
        catalog: &ProjectCatalog,
        candidate_id: ActionId,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
        expected_workspace_revision: Sha256Digest,
        created_at_ms: i64,
    ) -> Result<ShadowCandidateReceipt, ShadowWorkspaceError> {
        validate_candidate_request(candidate_id, created_at_ms)?;
        grants.integrity_check()?;
        catalog.integrity_check()?;
        let authority = grants.authorize_project_read(
            grant_id,
            owner_id,
            profile_id,
            conversation_id,
            expected_workspace_revision,
            catalog,
        )?;
        if !authority.read_only || !authority.untrusted || authority.grants_capability {
            return Err(ShadowWorkspaceError::InvalidAuthority);
        }
        validate_disjoint_roots(&authority.canonical_root, &self.profile.state_root)?;
        let snapshot = catalog.require_snapshot(expected_workspace_revision)?;
        if snapshot.snapshot_sha256 != authority.snapshot_sha256
            || snapshot.project_id != authority.project_id
            || (self.profile.version == 1 && snapshot.summary.discovery_truncated)
        {
            return Err(ShadowWorkspaceError::InvalidAuthority);
        }
        if self.profile.version == 1 {
            validate_snapshot_limits(&snapshot.files, &self.profile)?;
        }
        let exclusion_manifest_sha256 = digest_json(&snapshot.exclusions)?;
        let source = ShadowCandidateSource::DirectoryGrant {
            grant_id,
            owner_id,
            profile_id,
            conversation_id,
            project_id: snapshot.project_id,
            canonical_root: authority.canonical_root.clone(),
            snapshot_sha256: snapshot.snapshot_sha256,
            workspace_revision: snapshot.workspace_revision,
            manifest_sha256: snapshot.manifest_sha256,
            exclusion_manifest_sha256,
            exclusion_count: snapshot.exclusions.len(),
        };
        if path_entry_exists(&self.entry_path(candidate_id))? {
            return self.open_matching(candidate_id, &source);
        }

        let staging = tempfile::Builder::new()
            .prefix(".shadow-staging-")
            .tempdir_in(&self.entries_root)?;
        #[cfg(target_os="linux")]
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(staging.path())?;
        let workspace = staging.path().join(WORKSPACE_DIRECTORY);
        create_private_directory(&workspace)?;
        let complete_evidence = if self.profile.version == 2 {
            Some(
                local_ai_store::EvidenceStore::open(
                    self.profile.state_root.join("complete-evidence"),
                )
                .map_err(std::io::Error::other)?,
            )
        } else {
            None
        };
        let complete = complete_evidence
            .as_ref()
            .map(|evidence| capture_complete(&authority.canonical_root, evidence, &self.profile))
            .transpose()?;
        let (
            files,
            total_bytes,
            directories,
            protected_files,
            protected_directories,
            protected_total_bytes,
        ) = if let Some(complete) = &complete {
            verify_catalog_revision_files(&snapshot.files, complete)?;
            let candidate_snapshot = RepositorySnapshot::new(
                complete
                    .files()
                    .iter()
                    .filter(|file| !is_controller_metadata_path(&file.path))
                    .cloned()
                    .collect(),
                complete
                    .directories()
                    .iter()
                    .filter(|(path, _)| !is_controller_metadata_path(path))
                    .map(|(path, mode)| (path.clone(), *mode))
                    .collect(),
                repository_snapshot_limits(&self.profile),
            )
            .map_err(std::io::Error::other)?;
            crate::repository::write_repository_snapshot(
                &workspace,
                &candidate_snapshot,
                complete_evidence.as_ref().expect("complete evidence"),
            )?;
            let files: Vec<_> = candidate_snapshot
                .files()
                .iter()
                .map(|file| ShadowCandidateFile {
                    path: file.path.clone(),
                    size_bytes: file.bytes,
                    content_sha256: file.content_sha256,
                    source_mode: file.mode,
                    candidate_mode: file.mode & 0o777,
                })
                .collect();
            let total = files.iter().map(|file| file.size_bytes).sum();
            let protected_files = complete
                .files()
                .iter()
                .filter(|file| is_controller_metadata_path(&file.path))
                .map(|file| ShadowCandidateFile {
                    path: file.path.clone(),
                    size_bytes: file.bytes,
                    content_sha256: file.content_sha256,
                    source_mode: file.mode,
                    candidate_mode: file.mode & 0o777,
                })
                .collect::<Vec<_>>();
            let protected_total = protected_files.iter().map(|file| file.size_bytes).sum();
            let protected_directories = complete
                .directories()
                .iter()
                .filter(|(path, _)| is_controller_metadata_path(path))
                .map(|(path, mode)| (path.clone(), *mode))
                .collect();
            (
                files,
                total,
                Some(candidate_snapshot.directories().clone()),
                protected_files,
                protected_directories,
                protected_total,
            )
        } else {
            let mut files = Vec::with_capacity(snapshot.files.len());
            let mut total_bytes = 0_u64;
            for file in &snapshot.files {
                let candidate = materialize_catalog_file(catalog, &workspace, file)?;
                total_bytes = total_bytes
                    .checked_add(candidate.size_bytes)
                    .ok_or(ShadowWorkspaceError::LimitExceeded)?;
                if total_bytes > self.profile.maximum_total_bytes {
                    return Err(ShadowWorkspaceError::LimitExceeded);
                }
                files.push(candidate);
            }

            (files, total_bytes, None, Vec::new(), BTreeMap::new(), 0)
        };

        // Recheck the live grant, exact project snapshot, and catalog after
        // every owner byte has been copied. A source race never publishes.
        grants.integrity_check()?;
        catalog.integrity_check()?;
        let final_authority = grants.authorize_project_read(
            grant_id,
            owner_id,
            profile_id,
            conversation_id,
            expected_workspace_revision,
            catalog,
        )?;
        let final_snapshot = catalog.require_snapshot(expected_workspace_revision)?;
        if final_authority != authority
            || final_snapshot.snapshot_sha256 != snapshot.snapshot_sha256
        {
            return Err(ShadowWorkspaceError::SourceChanged);
        }
        // The catalog revision intentionally represents project contents, not
        // Unix permission bits. Observe the complete copied source twice here
        // so executable-mode drift is also part of the admitted snapshot.
        if let Some(complete) = &complete {
            let evidence = complete_evidence.as_ref().expect("complete evidence");
            for _ in 0..2 {
                if capture_complete(&authority.canonical_root, evidence, &self.profile)?
                    != *complete
                {
                    return Err(ShadowWorkspaceError::SourceChanged);
                }
            }
            // Recheck the grant/root identity after all complete-input observations.
            grants.integrity_check()?;
            if grants.authorize_project_read(
                grant_id,
                owner_id,
                profile_id,
                conversation_id,
                expected_workspace_revision,
                catalog,
            )? != authority
            {
                return Err(ShadowWorkspaceError::SourceChanged);
            }
        } else {
            verify_source_materialization(catalog, &snapshot.files, &files)?;
            verify_source_materialization(catalog, &snapshot.files, &files)?;
        }
        self.finish_staging(
            candidate_id,
            source,
            files,
            directories,
            protected_files,
            protected_directories,
            total_bytes,
            protected_total_bytes,
            created_at_ms,
            staging,
        )
    }

    /// Materialize one already content-addressed attachment as a writable
    /// isolated candidate without exposing or modifying its owner-side path.
    #[allow(clippy::too_many_arguments)]
    pub fn create_from_attachment(
        &self,
        candidate_id: ActionId,
        attachment_id: AttachmentId,
        relative_path: &str,
        payload: &[u8],
        expected_object_sha256: Sha256Digest,
        executable: bool,
        created_at_ms: i64,
    ) -> Result<ShadowCandidateReceipt, ShadowWorkspaceError> {
        validate_candidate_request(candidate_id, created_at_ms)?;
        validate_relative_path(relative_path)?;
        if !attachment_id.is_v7()
            || payload.len() as u64 > self.profile.maximum_file_bytes
            || payload.len() as u64 > self.profile.maximum_total_bytes
            || Sha256Digest::hash(payload) != expected_object_sha256
        {
            return Err(ShadowWorkspaceError::InvalidAttachment);
        }
        let source = ShadowCandidateSource::Attachment {
            attachment_id,
            object_sha256: expected_object_sha256,
        };
        if path_entry_exists(&self.entry_path(candidate_id))? {
            return self.open_matching(candidate_id, &source);
        }
        let staging = tempfile::Builder::new()
            .prefix(".shadow-staging-")
            .tempdir_in(&self.entries_root)?;
        #[cfg(target_os="linux")]
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(staging.path())?;
        let workspace = staging.path().join(WORKSPACE_DIRECTORY);
        create_private_directory(&workspace)?;
        let path = safe_candidate_path(&workspace, relative_path)?;
        create_private_parents(&workspace, &path)?;
        let candidate_mode = if executable { 0o700 } else { 0o600 };
        #[cfg(target_os="linux")]
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        #[cfg(windows)]
        let mut output=super::native_io::create_file(&path)?;
        output.write_all(payload)?;
        output.sync_all()?;
        #[cfg(target_os="linux")]
        fs::set_permissions(&path, fs::Permissions::from_mode(candidate_mode))?;
        #[cfg(windows)]
        let candidate_mode=super::native_io::identity(&path)?.mode & 0o7777;
        let file = ShadowCandidateFile {
            path: relative_path.to_owned(),
            size_bytes: payload.len() as u64,
            content_sha256: expected_object_sha256,
            source_mode: if executable { 0o100_755 } else { 0o100_644 },
            candidate_mode,
        };
        let directories = if self.profile.version == 2 {
            let evidence = local_ai_store::EvidenceStore::open(
                self.profile.state_root.join("complete-evidence"),
            )
            .map_err(std::io::Error::other)?;
            Some(
                capture_complete(&workspace, &evidence, &self.profile)?
                    .directories()
                    .clone(),
            )
        } else {
            None
        };
        self.finish_staging(
            candidate_id,
            source,
            vec![file],
            directories,
            Vec::new(),
            BTreeMap::new(),
            payload.len() as u64,
            0,
            created_at_ms,
            staging,
        )
    }

    pub fn open_candidate(
        &self,
        candidate_id: ActionId,
    ) -> Result<ShadowCandidateReceipt, ShadowWorkspaceError> {
        let receipt = self.intake_receipt(candidate_id)?;
        verify_candidate_files(&receipt, &self.profile)?;
        Ok(receipt)
    }

    /// Load only the immutable intake receipt. Mutable workbench callers must
    /// independently verify an exact controller-recorded candidate checkpoint
    /// before treating its workspace as resumable.
    pub(crate) fn intake_receipt(
        &self,
        candidate_id: ActionId,
    ) -> Result<ShadowCandidateReceipt, ShadowWorkspaceError> {
        let entry = self.entry_path(candidate_id);
        validate_private_directory(&entry)?;
        let receipt_path = entry.join(RECEIPT_FILE);
        validate_private_file(&receipt_path)?;
        let bytes = read_bounded(&receipt_path, MAX_RECEIPT_BYTES)?;
        let receipt: ShadowCandidateReceipt = serde_json::from_slice(&bytes)?;
        if receipt.version != self.profile.version
            || (receipt.version == 2) != receipt.directories.is_some()
            || receipt.candidate_id != candidate_id
            || receipt.entry_path != entry
            || receipt.workspace_path != entry.join(WORKSPACE_DIRECTORY)
            || receipt.profile_sha256 != self.profile_sha256
            || receipt.owner_content_mutated
            || receipt.created_at_ms < 0
            || receipt.files.is_empty()
            || receipt
                .files
                .len()
                .saturating_add(receipt.protected_files.len())
                > self.profile.maximum_files
            || receipt
                .total_bytes
                .checked_add(receipt.protected_total_bytes)
                .is_none_or(|total| total > self.profile.maximum_total_bytes)
            || receipt
                .files
                .iter()
                .any(|file| is_controller_metadata_path(&file.path))
            || receipt
                .protected_files
                .iter()
                .any(|file| !is_controller_metadata_path(&file.path))
            || receipt
                .protected_directories
                .keys()
                .any(|path| !is_controller_metadata_path(path))
            || receipt
                .protected_files
                .iter()
                .map(|file| file.size_bytes)
                .sum::<u64>()
                != receipt.protected_total_bytes
            || receipt.integrity_sha256 != receipt_digest(&receipt)?
        {
            return Err(ShadowWorkspaceError::ReceiptMismatch);
        }
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_staging(
        &self,
        candidate_id: ActionId,
        source: ShadowCandidateSource,
        mut files: Vec<ShadowCandidateFile>,
        directories: Option<BTreeMap<String, u32>>,
        mut protected_files: Vec<ShadowCandidateFile>,
        protected_directories: BTreeMap<String, u32>,
        total_bytes: u64,
        protected_total_bytes: u64,
        created_at_ms: i64,
        staging: tempfile::TempDir,
    ) -> Result<ShadowCandidateReceipt, ShadowWorkspaceError> {
        files.sort_by(|left, right| left.path.cmp(&right.path));
        protected_files.sort_by(|left, right| left.path.cmp(&right.path));
        if files.is_empty()
            || files.len().saturating_add(protected_files.len()) > self.profile.maximum_files
            || total_bytes
                .checked_add(protected_total_bytes)
                .is_none_or(|total| total > self.profile.maximum_total_bytes)
        {
            return Err(ShadowWorkspaceError::LimitExceeded);
        }
        let final_entry = self.entry_path(candidate_id);
        let final_workspace = final_entry.join(WORKSPACE_DIRECTORY);
        let candidate_manifest_sha256 = candidate_manifest(&files, directories.as_ref())?;
        let candidate_revision_sha256 = digest_json(&(
            self.profile.version,
            candidate_id,
            &source,
            candidate_manifest_sha256,
        ))?;
        let mut receipt = ShadowCandidateReceipt {
            version: self.profile.version,
            candidate_id,
            source,
            entry_path: final_entry.clone(),
            workspace_path: final_workspace,
            files,
            directories,
            protected_files,
            protected_directories,
            protected_total_bytes,
            total_bytes,
            candidate_manifest_sha256,
            candidate_revision_sha256,
            profile_sha256: self.profile_sha256,
            owner_content_mutated: false,
            created_at_ms,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        receipt.integrity_sha256 = receipt_digest(&receipt)?;
        let receipt_bytes = serde_json::to_vec(&receipt)?;
        if receipt_bytes.len() as u64 > MAX_RECEIPT_BYTES {
            return Err(ShadowWorkspaceError::LimitExceeded);
        }
        #[cfg(target_os="linux")]
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(staging.path().join(RECEIPT_FILE))?;
        #[cfg(windows)]
        let mut output=super::native_io::create_file(&staging.path().join(RECEIPT_FILE))?;
        output.write_all(&receipt_bytes)?;
        output.write_all(b"\n")?;
        output.sync_all()?;
        sync_directory_tree(staging.path(), self.profile.maximum_files.saturating_mul(2))?;
        let staging_path = staging.path().to_path_buf();
        #[cfg(target_os="linux")]
        let publication=renameat_with(CWD,&staging_path,CWD,&final_entry,RenameFlags::NOREPLACE).map_err(std::io::Error::from);
        #[cfg(windows)]
        let publication=super::native_io::rename_no_replace(&staging_path,&final_entry);
        match publication {
            Ok(()) => {
                // The directory now lives at `final_entry`; prevent TempDir's
                // cleanup from treating the moved staging path as its target.
                let _ = staging.keep();
            }
            Err(error) => {
                let error = std::io::Error::from(error);
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    return self.open_matching(candidate_id, &receipt.source);
                }
                return Err(error.into());
            }
        }
        sync_directory(&self.entries_root)?;
        self.open_matching(candidate_id, &receipt.source)
    }

    fn open_matching(
        &self,
        candidate_id: ActionId,
        expected_source: &ShadowCandidateSource,
    ) -> Result<ShadowCandidateReceipt, ShadowWorkspaceError> {
        let receipt = self.open_candidate(candidate_id)?;
        if &receipt.source != expected_source {
            return Err(ShadowWorkspaceError::CandidateIdentityConflict);
        }
        Ok(receipt)
    }

    fn entry_path(&self, candidate_id: ActionId) -> PathBuf {
        self.entries_root.join(format!("candidate-{candidate_id}"))
    }
}

fn candidate_manifest(
    files: &[ShadowCandidateFile],
    directories: Option<&BTreeMap<String, u32>>,
) -> Result<Sha256Digest, ShadowWorkspaceError> {
    match directories {
        Some(directories) => digest_json(&(files, directories)),
        None => digest_json(&files),
    }
}

fn verify_catalog_revision_files(
    catalog_files: &[ProjectFile],
    complete: &local_ai_controller::RepositorySnapshot,
) -> Result<(), ShadowWorkspaceError> {
    let complete_files = complete
        .files()
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    for catalog_file in catalog_files {
        let Some(complete_file) = complete_files.get(catalog_file.path.as_str()) else {
            return Err(ShadowWorkspaceError::SourceChanged);
        };
        if complete_file.bytes != catalog_file.size_bytes
            || complete_file.content_sha256 != catalog_file.content_sha256
        {
            return Err(ShadowWorkspaceError::SourceChanged);
        }
    }
    Ok(())
}

pub(crate) fn capture_complete(
    root: &Path,
    evidence: &local_ai_store::EvidenceStore,
    profile: &ShadowWorkspaceProfile,
) -> Result<local_ai_controller::RepositorySnapshot, ShadowWorkspaceError> {
    let filesystem = crate::NativeProjectFilesystem::open_read_only(
        root,
        usize::try_from(profile.maximum_file_bytes)
            .map_err(|_| ShadowWorkspaceError::InvalidProfile)?,
        profile.maximum_files.saturating_mul(2),
    )
    .map_err(std::io::Error::other)?;
    Ok(crate::repository::capture_repository_snapshot(
        &filesystem,
        evidence,
        local_ai_controller::RepositorySnapshotLimits {
            max_files: profile.maximum_files,
            max_entries: profile.maximum_files.saturating_mul(2),
            max_file_bytes: profile.maximum_file_bytes,
            max_total_bytes: profile.maximum_total_bytes,
        },
        |_| true,
    )?)
}

fn materialize_catalog_file(
    catalog: &ProjectCatalog,
    workspace: &Path,
    file: &ProjectFile,
) -> Result<ShadowCandidateFile, ShadowWorkspaceError> {
    validate_relative_path(&file.path)?;
    let path = safe_candidate_path(workspace, &file.path)?;
    create_private_parents(workspace, &path)?;
    #[cfg(target_os="linux")]
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    #[cfg(windows)]
    let mut output=super::native_io::create_file(&path)?;
    let copied = catalog.copy_verified_file_to(file, &mut output)?;
    output.sync_all()?;
    let candidate_mode = if copied.source_mode & 0o111 != 0 {
        0o700
    } else {
        0o600
    };
    #[cfg(target_os="linux")]
    fs::set_permissions(&path, fs::Permissions::from_mode(candidate_mode))?;
    #[cfg(windows)]
    let candidate_mode=super::native_io::identity(&path)?.mode & 0o7777;
    Ok(ShadowCandidateFile {
        path: copied.path,
        size_bytes: copied.size_bytes,
        content_sha256: copied.content_sha256,
        source_mode: copied.source_mode,
        candidate_mode,
    })
}

fn verify_source_materialization(
    catalog: &ProjectCatalog,
    source_files: &[ProjectFile],
    copied_files: &[ShadowCandidateFile],
) -> Result<(), ShadowWorkspaceError> {
    if source_files.len() != copied_files.len() {
        return Err(ShadowWorkspaceError::SourceChanged);
    }
    for (source, copied) in source_files.iter().zip(copied_files) {
        let observed = catalog.copy_verified_file_to(source, &mut std::io::sink())?;
        if observed.path != copied.path
            || observed.size_bytes != copied.size_bytes
            || observed.content_sha256 != copied.content_sha256
            || observed.source_mode != copied.source_mode
        {
            return Err(ShadowWorkspaceError::SourceChanged);
        }
    }
    Ok(())
}

fn validate_profile(profile: &ShadowWorkspaceProfile) -> Result<(), ShadowWorkspaceError> {
    if !matches!(profile.version, 1 | 2)
        || !profile.state_root.is_absolute()
        || profile.state_root == Path::new("/")
        || profile.maximum_files == 0
        || profile.maximum_files > MAX_HARD_FILES
        || profile.maximum_file_bytes == 0
        || profile.maximum_file_bytes > MAX_HARD_FILE_BYTES
        || profile.maximum_total_bytes < profile.maximum_file_bytes
        || profile.maximum_total_bytes > MAX_HARD_TOTAL_BYTES
    {
        return Err(ShadowWorkspaceError::InvalidProfile);
    }
    Ok(())
}

fn validate_candidate_request(
    candidate_id: ActionId,
    created_at_ms: i64,
) -> Result<(), ShadowWorkspaceError> {
    if !candidate_id.is_v7() || created_at_ms < 0 {
        return Err(ShadowWorkspaceError::InvalidCandidateRequest);
    }
    Ok(())
}

fn validate_snapshot_limits(
    files: &[ProjectFile],
    profile: &ShadowWorkspaceProfile,
) -> Result<(), ShadowWorkspaceError> {
    if files.is_empty() || files.len() > profile.maximum_files {
        return Err(ShadowWorkspaceError::LimitExceeded);
    }
    let mut total = 0_u64;
    for file in files {
        validate_relative_path(&file.path)?;
        if file.size_bytes > profile.maximum_file_bytes {
            return Err(ShadowWorkspaceError::LimitExceeded);
        }
        total = total
            .checked_add(file.size_bytes)
            .ok_or(ShadowWorkspaceError::LimitExceeded)?;
        if total > profile.maximum_total_bytes {
            return Err(ShadowWorkspaceError::LimitExceeded);
        }
    }
    Ok(())
}

fn validate_disjoint_roots(source: &Path, state: &Path) -> Result<(), ShadowWorkspaceError> {
    let source = source.canonicalize()?;
    let state = state.canonicalize()?;
    if source.starts_with(&state) || state.starts_with(&source) {
        return Err(ShadowWorkspaceError::OverlappingRoots);
    }
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<(), ShadowWorkspaceError> {
    let path = Path::new(path);
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(ShadowWorkspaceError::InvalidRelativePath);
    }
    Ok(())
}

fn safe_candidate_path(root: &Path, relative: &str) -> Result<PathBuf, ShadowWorkspaceError> {
    validate_relative_path(relative)?;
    let path = root.join(relative);
    if !path.starts_with(root) {
        return Err(ShadowWorkspaceError::InvalidRelativePath);
    }
    Ok(path)
}

fn create_private_parents(root: &Path, file: &Path) -> Result<(), ShadowWorkspaceError> {
    let parent = file
        .parent()
        .ok_or(ShadowWorkspaceError::InvalidRelativePath)?;
    let relative = parent
        .strip_prefix(root)
        .map_err(|_| ShadowWorkspaceError::InvalidRelativePath)?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(component) = component else {
            return Err(ShadowWorkspaceError::InvalidRelativePath);
        };
        current.push(component);
        create_private_directory(&current)?;
        validate_private_directory(&current)?;
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn create_private_directory(path: &Path) -> Result<(), ShadowWorkspaceError> {
    match fs::symlink_metadata(path) {
        Ok(_) => return validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut builder = fs::DirBuilder::new();
    match builder.mode(0o700).create(path) {
        Ok(()) => validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_private_directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

fn path_entry_exists(path: &Path) -> Result<bool, ShadowWorkspaceError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os="linux")]
fn validate_private_directory(path: &Path) -> Result<(), ShadowWorkspaceError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_dir()
        || metadata.mode() & 0o077 != 0
    {
        return Err(ShadowWorkspaceError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn validate_private_file(path: &Path) -> Result<(), ShadowWorkspaceError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err(ShadowWorkspaceError::UnsafeStateObject);
    }
    Ok(())
}

fn verify_candidate_files(
    receipt: &ShadowCandidateReceipt,
    profile: &ShadowWorkspaceProfile,
) -> Result<(), ShadowWorkspaceError> {
    validate_private_directory(&receipt.workspace_path)?;
    if let Some(directories) = &receipt.directories {
        let evidence =
            local_ai_store::EvidenceStore::open(profile.state_root.join("complete-evidence"))
                .map_err(std::io::Error::other)?;
        if capture_complete(&receipt.workspace_path, &evidence, profile)?.directories()
            != directories
        {
            return Err(ShadowWorkspaceError::CandidateChanged);
        }
    }
    let observed_paths = collect_regular_paths(&receipt.workspace_path, profile.maximum_files)?;
    let expected_paths = receipt
        .files
        .iter()
        .map(|file| file.path.clone())
        .collect::<BTreeSet<_>>();
    if observed_paths != expected_paths {
        return Err(ShadowWorkspaceError::CandidateChanged);
    }
    let mut total = 0_u64;
    for expected in &receipt.files {
        validate_relative_path(&expected.path)?;
        if expected.size_bytes > profile.maximum_file_bytes {
            return Err(ShadowWorkspaceError::LimitExceeded);
        }
        let path = safe_candidate_path(&receipt.workspace_path, &expected.path)?;
        #[cfg(target_os="linux")]
        let metadata_before = fs::symlink_metadata(&path)?;
        #[cfg(windows)]
        let metadata_before=super::native_io::identity(&path)?;
        #[cfg(target_os="linux")]
        let valid= !metadata_before.file_type().is_symlink() && metadata_before.file_type().is_file()
            && metadata_before.nlink()==1 && metadata_before.len()==expected.size_bytes
            && metadata_before.mode() & 0o7777==expected.candidate_mode;
        #[cfg(windows)]
        let valid=metadata_before.links==1 && metadata_before.size==i64::try_from(expected.size_bytes).unwrap_or(-1)
            && metadata_before.mode & 0o170000==0o100000 && metadata_before.mode & 0o7777==expected.candidate_mode;
        if !valid
        {
            return Err(ShadowWorkspaceError::CandidateChanged);
        }
        let (bytes, sha256) = digest_file(&path, profile.maximum_file_bytes)?;
        #[cfg(target_os="linux")]
        let metadata_after = fs::symlink_metadata(&path)?;
        #[cfg(windows)]
        let metadata_after=super::native_io::identity(&path)?;
        if metadata_fingerprint(&metadata_before) != metadata_fingerprint(&metadata_after)
            || bytes != expected.size_bytes
            || sha256 != expected.content_sha256
        {
            return Err(ShadowWorkspaceError::CandidateChanged);
        }
        total = total
            .checked_add(bytes)
            .ok_or(ShadowWorkspaceError::LimitExceeded)?;
    }
    if total != receipt.total_bytes
        || total > profile.maximum_total_bytes
        || candidate_manifest(&receipt.files, receipt.directories.as_ref())?
            != receipt.candidate_manifest_sha256
        || digest_json(&(
            receipt.version,
            receipt.candidate_id,
            &receipt.source,
            receipt.candidate_manifest_sha256,
        ))? != receipt.candidate_revision_sha256
    {
        return Err(ShadowWorkspaceError::CandidateChanged);
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn metadata_fingerprint(metadata: &fs::Metadata) -> (u64, u64, u64, u32, u64, i64, i64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mode(),
        metadata.nlink(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

fn collect_regular_paths(
    root: &Path,
    maximum_files: usize,
) -> Result<BTreeSet<String>, ShadowWorkspaceError> {
    let mut pending = vec![root.to_path_buf()];
    let mut paths = BTreeSet::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let metadata = entry.file_type()?;
            let path = entry.path();
            if metadata.is_symlink() {
                return Err(ShadowWorkspaceError::CandidateChanged);
            }
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .map_err(|_| ShadowWorkspaceError::CandidateChanged)?;
                let text = relative
                    .to_str()
                    .ok_or(ShadowWorkspaceError::InvalidRelativePath)?
                    .to_owned();
                #[cfg(windows)]
                let text=text.replace('\\',"/");
                validate_relative_path(&text)?;
                if !paths.insert(text) || paths.len() > maximum_files {
                    return Err(ShadowWorkspaceError::LimitExceeded);
                }
            } else {
                return Err(ShadowWorkspaceError::CandidateChanged);
            }
        }
    }
    Ok(paths)
}

fn digest_file(
    path: &Path,
    maximum_bytes: u64,
) -> Result<(u64, Sha256Digest), ShadowWorkspaceError> {
    #[cfg(target_os="linux")]
    let mut file = File::open(path)?;
    #[cfg(windows)]
    let mut file=super::native_io::open_file(path)?;
    let mut hasher = Sha256::new();
    let mut observed = 0_u64;
    let mut buffer = vec![0_u8; 256 * 1024].into_boxed_slice();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        observed = observed.saturating_add(read as u64);
        if observed > maximum_bytes {
            return Err(ShadowWorkspaceError::LimitExceeded);
        }
        hasher.update(&buffer[..read]);
    }
    Ok((observed, Sha256Digest::from_bytes(hasher.finalize().into())))
}

fn read_bounded(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>, ShadowWorkspaceError> {
    #[cfg(target_os="linux")]
    let mut file = File::open(path)?;
    #[cfg(windows)]
    let mut file=super::native_io::open_file(path)?;
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(maximum_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum_bytes {
        return Err(ShadowWorkspaceError::LimitExceeded);
    }
    Ok(bytes)
}

fn receipt_digest(receipt: &ShadowCandidateReceipt) -> Result<Sha256Digest, ShadowWorkspaceError> {
    let mut value = receipt.clone();
    value.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    digest_json(&value)
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, ShadowWorkspaceError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

fn sync_directory_tree(root: &Path, maximum_entries: usize) -> Result<(), ShadowWorkspaceError> {
    let mut pending = vec![root.to_path_buf()];
    let mut directories = Vec::new();
    let mut observed = 0_usize;
    while let Some(directory) = pending.pop() {
        observed = observed.saturating_add(1);
        if observed > maximum_entries.saturating_add(16) {
            return Err(ShadowWorkspaceError::LimitExceeded);
        }
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pending.push(entry.path());
            }
        }
        directories.push(directory);
    }
    for directory in directories.into_iter().rev() {
        sync_directory(&directory)?;
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn sync_directory(path: &Path) -> Result<(), ShadowWorkspaceError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum ShadowWorkspaceError {
    #[error("hidden shadow workspace profile is invalid")]
    InvalidProfile,
    #[error("hidden shadow candidate request is invalid")]
    InvalidCandidateRequest,
    #[error("hidden shadow workspace state object is unsafe")]
    UnsafeStateObject,
    #[error("owner source and hidden shadow state roots overlap")]
    OverlappingRoots,
    #[error("workspace read authority is invalid or incomplete")]
    InvalidAuthority,
    #[error("shadow attachment identity or payload is invalid")]
    InvalidAttachment,
    #[error("shadow path is not a canonical relative path")]
    InvalidRelativePath,
    #[error("shadow candidate limits were exceeded")]
    LimitExceeded,
    #[error("owner source changed during shadow materialization")]
    SourceChanged,
    #[error("shadow candidate changed or contains an unrecorded object")]
    CandidateChanged,
    #[error("shadow candidate receipt is corrupt or mismatched")]
    ReceiptMismatch,
    #[error("candidate identity was reused for a different source")]
    CandidateIdentityConflict,
    #[error(transparent)]
    Grant(#[from] WorkspaceGrantError),
    #[error(transparent)]
    Project(#[from] ProjectCatalogError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(windows)]
fn create_private_directory(path: &Path) -> Result<(), ShadowWorkspaceError> {
    super::native_io::create_directory(path)?;
    Ok(())
}
#[cfg(windows)]
fn validate_private_directory(path: &Path) -> Result<(), ShadowWorkspaceError> {
    super::native_io::directory(path).map_err(|_| ShadowWorkspaceError::UnsafeStateObject)
}
#[cfg(windows)]
fn validate_private_file(path: &Path) -> Result<(), ShadowWorkspaceError> {
    super::native_io::private_file(path)
        .map(drop)
        .map_err(|_| ShadowWorkspaceError::UnsafeStateObject)
}
#[cfg(windows)]
fn sync_directory(path: &Path) -> Result<(), ShadowWorkspaceError> {
    super::native_io::sync_directory(path)?;
    Ok(())
}
#[cfg(windows)]
fn metadata_fingerprint(
    s: &local_ai_host::filesystem::FileState,
) -> local_ai_host::filesystem::FileState {
    *s
}
