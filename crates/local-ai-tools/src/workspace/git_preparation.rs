//! Pre-effect Git authority. A retained intent is not a completion receipt.
//! Only the native controller constructs these records; they are not tool input.
use super::types::{GitWorkspaceError, GitWorkspaceProfile};
use crate::process::scoped_windows::{
    ScopedAuthority, ScopedCapability, ScopedDirectory, ScopedDirectoryAccess,
    ScopedDirectoryBinding, ScopedInvocation, ScopedInvocationOrigin,
};
use crate::scoped_attempt::ScopedAttemptIdentity;
use local_ai_core::{ActionId, Sha256Digest};
use local_ai_store::{EvidenceStore, Ledger};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeGitPreparationPhase {
    ReadOnly,
    CreateWorktree,
    Materialize,
    Seal,
    Attest,
    PromotionTransfer,
    PromotionImport,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeGitPreparation {
    pub version: u16,
    pub authority: ScopedAuthority,
    pub source_attempt: Option<ScopedAttemptIdentity>,
    pub workspace_profile_sha256: Sha256Digest,
    pub phase: NativeGitPreparationPhase,
    pub git_common_directory: Option<PathBuf>,
    pub candidate_id: Option<ActionId>,
    pub candidate_path: Option<PathBuf>,
    pub git_admin_path: Option<PathBuf>,
    pub verification_bundle_sha256: Option<Sha256Digest>,
}

impl NativeGitPreparation {
    pub fn retain(
        &self,
        profile: &GitWorkspaceProfile,
        evidence: &EvidenceStore,
    ) -> Result<Sha256Digest, GitWorkspaceError> {
        self.verify_profile(profile, evidence)?;
        Ok(evidence.put_bytes(&serde_json::to_vec(self)?)?.sha256)
    }

    /// Resolve the accepted resource paths independently before a native grant.
    /// Launch recovery still reconciles its exact process/effect journal; this
    /// record never licenses replay of an ambiguous or completed command.
    pub fn verify_invocation(
        &self,
        profile: &GitWorkspaceProfile,
        evidence: &EvidenceStore,
        invocation: &ScopedInvocation,
        preparation_sha256: Sha256Digest,
    ) -> Result<(), GitWorkspaceError> {
        self.verify_profile(profile, evidence)?;
        if self.authority != invocation.authority
            || invocation.request.capability != ScopedCapability::GitLocal
            || invocation.request.program != profile.git
            || invocation.request.directories != self.directories(preparation_sha256)?
            || self.source_attempt.as_ref()
                != match &invocation.origin {
                    ScopedInvocationOrigin::ModelAttempt(attempt) => Some(attempt),
                    ScopedInvocationOrigin::RuntimeService(_)
                        if self.phase == NativeGitPreparationPhase::ReadOnly =>
                    {
                        None
                    }
                    _ => return Err(GitWorkspaceError::CandidateIdentityMismatch),
                }
        {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        let retained = evidence.verify(preparation_sha256)?;
        if evidence.read_verified(retained.sha256, retained.bytes, 1024 * 1024)?
            != serde_json::to_vec(self)?
        {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        let command = evidence.verify(invocation.request.request_evidence_sha256)?;
        let bytes = evidence.read_verified(command.sha256, command.bytes, 16 * 1024 * 1024)?;
        let command: serde_json::Value = serde_json::from_slice(&bytes)?;
        let request = &invocation.request;
        let (stdout, stderr) = match &request.io {
            crate::process::scoped_windows::ScopedIo::Bounded {
                maximum_stdout_bytes,
                maximum_stderr_bytes,
                readiness_prefix: None,
                release_stdin: None,
            } => (*maximum_stdout_bytes, *maximum_stderr_bytes),
            _ => return Err(GitWorkspaceError::CandidateIdentityMismatch),
        };
        if command["schema"] != "local-ai.native-scoped-git-command.v1"
            || command["workspace_profile_sha256"]
                != serde_json::to_value(self.workspace_profile_sha256)?
            || command["working_directory"] != serde_json::to_value(&request.working_directory)?
            || command["arguments"] != serde_json::to_value(&request.arguments)?
            || command["environment"] != serde_json::to_value(&request.environment)?
            || command["directories"] != serde_json::to_value(&request.directories)?
            || command["timeout_ms"] != request.timeout_ms
            || command["terminate_grace_ms"] != request.terminate_grace_ms
            || command["maximum_stdout_bytes"] != stdout
            || command["maximum_stderr_bytes"] != stderr
            || command["source_attempt"] != serde_json::to_value(&self.source_attempt)?
        {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        if let ScopedInvocationOrigin::RuntimeService(service) = &invocation.origin {
            if command["runtime_service"] != serde_json::to_value(service)? {
                return Err(GitWorkspaceError::CandidateIdentityMismatch);
            }
        }
        Ok(())
    }

    pub fn directories(
        &self,
        sha: Sha256Digest,
    ) -> Result<Vec<ScopedDirectory>, GitWorkspaceError> {
        let mut dirs = vec![ScopedDirectory {
            root: self.authority.project_root.clone(),
            access: ScopedDirectoryAccess::ReadOnly,
            binding: ScopedDirectoryBinding::SelectedProject {
                desktop_binding_evidence_sha256: self.authority.desktop_binding_evidence_sha256,
            },
        }];
        let common_write = matches!(
            self.phase,
            NativeGitPreparationPhase::CreateWorktree | NativeGitPreparationPhase::PromotionImport
        );
        if let Some(common) = &self.git_common_directory {
            dirs.push(prepared_directory(common, common_write, sha));
        }
        if let Some(candidate) = &self.candidate_path {
            dirs.push(prepared_directory(
                candidate,
                self.phase != NativeGitPreparationPhase::ReadOnly
                    && self.phase != NativeGitPreparationPhase::PromotionImport,
                sha,
            ));
        }
        if let Some(admin) = &self.git_admin_path {
            // The common root already covers administration during creation
            // or promotion. Avoid ambiguous duplicate/nested grant records.
            if !common_write {
                dirs.push(prepared_directory(
                    admin,
                    self.phase != NativeGitPreparationPhase::ReadOnly,
                    sha,
                ));
            }
        }
        Ok(dirs)
    }

    fn verify_profile(
        &self,
        profile: &GitWorkspaceProfile,
        evidence: &EvidenceStore,
    ) -> Result<(), GitWorkspaceError> {
        if self.version != 1
            || profile.mode != crate::process::WindowsAccessMode::Limited
            || self.workspace_profile_sha256 != Sha256Digest::hash(&serde_json::to_vec(profile)?)
            || profile.repository_root != self.authority.project_root
            || self.authority.project_root.canonicalize()? != self.authority.project_root
            || profile.candidates_root.canonicalize()? != profile.candidates_root
            || profile
                .candidates_root
                .starts_with(&profile.repository_root)
            || profile
                .repository_root
                .starts_with(&profile.candidates_root)
        {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        if let Some(attempt) = &self.source_attempt {
            attempt
                .validate()
                .map_err(|_| GitWorkspaceError::CandidateIdentityMismatch)?;
            if self.authority.task_id != Some(attempt.task_id)
                || self.authority.workbench_id != Some(attempt.workbench_id)
            {
                return Err(GitWorkspaceError::CandidateIdentityMismatch);
            }
        } else if self.phase != NativeGitPreparationPhase::ReadOnly {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        if let Some(common) = &self.git_common_directory {
            if resolve_source_common_directory(&profile.repository_root)?.as_ref() != Some(common) {
                return Err(GitWorkspaceError::InvalidGitAdminPath);
            }
        } else if self.phase != NativeGitPreparationPhase::ReadOnly {
            return Err(GitWorkspaceError::InvalidGitAdminPath);
        }
        match (
            self.candidate_id,
            &self.candidate_path,
            &self.git_admin_path,
        ) {
            (None, None, None) if self.phase == NativeGitPreparationPhase::ReadOnly => {}
            (Some(id), Some(candidate), admin) if id.is_v7() => {
                if *candidate != profile.candidates_root.join(format!("candidate-{id}")) {
                    return Err(GitWorkspaceError::CandidateIdentityMismatch);
                }
                if self.phase == NativeGitPreparationPhase::CreateWorktree {
                    if admin.is_some() {
                        return Err(GitWorkspaceError::InvalidGitAdminPath);
                    }
                    if candidate.exists()
                        && (candidate.canonicalize()? != *candidate
                            || fs::read_dir(candidate)?.next().is_some())
                    {
                        return Err(GitWorkspaceError::CandidateExists);
                    }
                } else {
                    let common = self
                        .git_common_directory
                        .as_ref()
                        .ok_or(GitWorkspaceError::InvalidGitAdminPath)?;
                    let admin = admin
                        .as_ref()
                        .ok_or(GitWorkspaceError::InvalidGitAdminPath)?;
                    if candidate.canonicalize()? != *candidate
                        || admin.canonicalize()? != *admin
                        || admin.parent() != Some(common.join("worktrees").as_path())
                        || resolve_gitdir(candidate)? != *admin
                    {
                        return Err(GitWorkspaceError::InvalidGitAdminPath);
                    }
                }
            }
            _ => return Err(GitWorkspaceError::CandidateIdentityMismatch),
        }
        if self.phase == NativeGitPreparationPhase::PromotionImport {
            let bundle_sha = self
                .verification_bundle_sha256
                .ok_or(GitWorkspaceError::InvalidVerificationBundle)?;
            let binding = evidence.verify(self.authority.desktop_binding_evidence_sha256)?;
            let bytes = evidence.read_verified(binding.sha256, binding.bytes, 1024 * 1024)?;
            let desktop: serde_json::Value = serde_json::from_slice(&bytes)?;
            let ledger_path = desktop["ledger_path"]
                .as_str()
                .map(PathBuf::from)
                .ok_or(GitWorkspaceError::InvalidVerificationBundle)?;
            let core = evidence
                .root()
                .parent()
                .ok_or(GitWorkspaceError::InvalidVerificationBundle)?;
            if ledger_path != core.join("ledger.db").canonicalize()? {
                return Err(GitWorkspaceError::InvalidVerificationBundle);
            }
            let ledger = Ledger::open_read_only(&ledger_path)
                .map_err(|_| GitWorkspaceError::InvalidVerificationBundle)?;
            let verified =
                super::verification::CandidateVerificationManager::new(&ledger, evidence)
                    .validate_retained_bundle(bundle_sha)
                    .map_err(|_| GitWorkspaceError::InvalidVerificationBundle)?;
            if Some(verified.bundle().candidate_id) != self.candidate_id {
                return Err(GitWorkspaceError::InvalidVerificationBundle);
            }
        } else if self.verification_bundle_sha256.is_some() {
            return Err(GitWorkspaceError::InvalidVerificationBundle);
        }
        Ok(())
    }
}

fn prepared_directory(path: &Path, write: bool, sha: Sha256Digest) -> ScopedDirectory {
    ScopedDirectory {
        root: path.into(),
        access: if write {
            ScopedDirectoryAccess::ReadWrite
        } else {
            ScopedDirectoryAccess::ReadOnly
        },
        binding: ScopedDirectoryBinding::GitPreparation {
            preparation_evidence_sha256: sha,
        },
    }
}

fn read_metadata(path: &Path) -> Result<String, GitWorkspaceError> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(16 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 16 * 1024 {
        return Err(GitWorkspaceError::InvalidGitAdminPath);
    }
    String::from_utf8(bytes).map_err(|_| GitWorkspaceError::InvalidGitAdminPath)
}

fn resolve_gitdir(project: &Path) -> Result<PathBuf, GitWorkspaceError> {
    let path = project.join(".git");
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.file_type().is_symlink() {
        return Err(GitWorkspaceError::InvalidGitAdminPath);
    }
    if metadata.is_dir() {
        return Ok(path.canonicalize()?);
    }
    if !metadata.is_file() {
        return Err(GitWorkspaceError::InvalidGitAdminPath);
    }
    let text = read_metadata(&path)?;
    let value = text
        .trim_end_matches(['\r', '\n'])
        .strip_prefix("gitdir: ")
        .filter(|v| !v.is_empty() && !v.contains(['\r', '\n', '\0']))
        .ok_or(GitWorkspaceError::InvalidGitAdminPath)?;
    Ok(project.join(value).canonicalize()?)
}

pub(super) fn resolve_source_common_directory(
    project: &Path,
) -> Result<Option<PathBuf>, GitWorkspaceError> {
    if !project.join(".git").try_exists()? {
        return Ok(None);
    }
    let gitdir = resolve_gitdir(project)?;
    let common_file = gitdir.join("commondir");
    if !common_file.try_exists()? {
        return Ok(Some(gitdir));
    }
    let text = read_metadata(&common_file)?;
    let value = text.trim_end_matches(['\r', '\n']);
    if value.is_empty() || value.contains(['\r', '\n', '\0']) {
        return Err(GitWorkspaceError::InvalidGitAdminPath);
    }
    Ok(Some(gitdir.join(value).canonicalize()?))
}
