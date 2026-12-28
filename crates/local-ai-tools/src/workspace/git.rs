#[path = "git_directory.rs"]
mod directory;
pub use directory::GitWorkspaceManager;

use super::ValidatedCandidateBundle;
use super::types::{
    GitCandidateAttestationReceipt, GitCandidateExecutionReceipt, GitCandidatePromotionReceipt,
    GitCandidateReceipt, GitCandidateSealReceipt, GitCommandReceipt, GitWorkspaceError,
    GitWorkspaceProfile,
};
use crate::{ProcessRunRequest, verify_pinned_executable};
use local_ai_core::{ActionId, Sha256Digest};
use local_ai_isolation::{BoundedChild, BoundedCommandSpec, BoundedCommandTermination};
use local_ai_store::EvidenceStore;
use serde::Serialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(windows)]
use super::git_windows::{
    WindowsGitLaunchProfile as ProcessSandboxProfile, WindowsGitProcessOutput as ProcessRunOutput,
    WindowsGitProcessRunner as GitProcessRunner,
};
#[cfg(target_os = "linux")]
use crate::{LinuxProcessRunner as GitProcessRunner, ProcessRunOutput, ProcessSandboxProfile};

const PROFILE_VERSION: u32 = 1;
const RECEIPT_VERSION: u32 = 1;
const MAX_REVISION_BYTES: usize = 256;
const PRIVATE_OBJECT_DIRECTORY: &str = "local-ai-objects-v1";
const PROMOTION_DIRECTORY: &str = "local-ai-promotion-v1";
const PROMOTION_BUNDLE: &str = "candidate.bundle";

struct GitRepositoryManager<'a> {
    profile: GitWorkspaceProfile,
    evidence: &'a EvidenceStore,
    git_common_directory: PathBuf,
    object_format: String,
    profile_sha256: Sha256Digest,
    isolation_profile_sha256: Sha256Digest,
    #[cfg(windows)]
    scoped: Option<super::git_scoped::WindowsGitScopedBinding>,
}

struct GitOutput {
    text: String,
    receipt: GitCommandReceipt,
}

struct ResolvedBase {
    commit: String,
    tree: String,
    commit_receipt: GitCommandReceipt,
    tree_receipt: GitCommandReceipt,
}

struct CreatedWorktree {
    candidate_path: PathBuf,
    git_admin_path: PathBuf,
    add_receipt: GitCommandReceipt,
}

struct MaterializedWorktree {
    isolation_sha256: Sha256Digest,
    materialization: ProcessRunOutput,
    clean_status: ProcessRunOutput,
}

impl<'a> GitRepositoryManager<'a> {
    pub fn open(
        profile: GitWorkspaceProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, GitWorkspaceError> {
        Self::open_bound(profile, evidence, #[cfg(windows)] None)
    }

    fn open_bound(
        mut profile: GitWorkspaceProfile,
        evidence: &'a EvidenceStore,
        #[cfg(windows)] scoped: Option<super::git_scoped::WindowsGitScopedBinding>,
    ) -> Result<Self, GitWorkspaceError> {
        #[cfg(windows)]
        if profile.mode == crate::process::WindowsAccessMode::Limited && scoped.is_none() {
            return Err(GitWorkspaceError::InvalidProfile("Limited Git requires its verified scoped executor"));
        }
        normalize_profile(&mut profile)?;
        verify_pinned_executable(&profile.git)?;
        #[cfg(target_os = "linux")]
        {
            verify_pinned_executable(&profile.bubblewrap)?;
            verify_pinned_executable(&profile.sandbox_helper)?;
        }
        let version =
            run_git_command_bound(&profile, evidence, &profile.repository_root, &["--version"], "startup.version", #[cfg(windows)] scoped.as_ref())?;
        if version.text.trim_end() != profile.git_version {
            return Err(GitWorkspaceError::InvalidProfile("Git version drift"));
        }
        let common = run_git_command_bound(
            &profile,
            evidence,
            &profile.repository_root,
            &[
                "-C",
                path_text(&profile.repository_root)?,
                "rev-parse",
                "--path-format=absolute",
                "--git-common-dir",
            ],
            "startup.common-directory",
            #[cfg(windows)] scoped.as_ref(),
        )?;
        let git_common_directory = PathBuf::from(single_line(&common.text)?)
            .canonicalize()
            .map_err(GitWorkspaceError::Io)?;
        if !git_common_directory.is_dir()
            || git_common_directory.starts_with(&profile.candidates_root)
        {
            return Err(GitWorkspaceError::InvalidProfile(
                "Git common directory identity",
            ));
        }
        let object_format = run_git_command_bound(
            &profile,
            evidence,
            &profile.repository_root,
            &[
                "-C",
                path_text(&profile.repository_root)?,
                "rev-parse",
                "--show-object-format",
            ],
            "startup.object-format",
            #[cfg(windows)] scoped.as_ref(),
        )?;
        let object_format = single_line(&object_format.text)?.to_owned();
        if !matches!(object_format.as_str(), "sha1" | "sha256") {
            return Err(GitWorkspaceError::InvalidProfile("Git object format"));
        }
        let profile_sha256 = digest_json(&profile)?;
        let isolation_profile_sha256 = isolation_digest(&profile, &git_common_directory)?;
        Ok(Self {
            profile,
            evidence,
            git_common_directory,
            object_format,
            profile_sha256,
            isolation_profile_sha256,
            #[cfg(windows)]
            scoped,
        })
    }

    #[must_use]
    pub const fn profile_sha256(&self) -> Sha256Digest {
        self.profile_sha256
    }

    #[must_use]
    pub const fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.isolation_profile_sha256
    }

    #[must_use]
    pub const fn profile(&self) -> &GitWorkspaceProfile {
        &self.profile
    }

    #[must_use]
    pub fn git_common_directory(&self) -> &Path {
        &self.git_common_directory
    }

    #[must_use]
    pub fn object_format(&self) -> &str {
        &self.object_format
    }

    pub fn create_candidate(
        &self,
        candidate_id: ActionId,
        requested_revision: &str,
        resolved_at_ms: i64,
    ) -> Result<GitCandidateReceipt, GitWorkspaceError> {
        validate_revision(requested_revision)?;
        if resolved_at_ms < 0 {
            return Err(GitWorkspaceError::InvalidProfile("negative timestamp"));
        }
        verify_pinned_executable(&self.profile.git)?;
        let base = self.resolve_base(requested_revision)?;
        let created = self.add_worktree(candidate_id, &base.commit)?;
        let materialized = self.materialize(candidate_id, &created, &base.commit)?;
        Ok(GitCandidateReceipt {
            version: RECEIPT_VERSION,
            candidate_id,
            requested_revision: requested_revision.to_owned(),
            base_commit: base.commit,
            base_tree: base.tree,
            repository_root: self.profile.repository_root.clone(),
            git_common_directory: self.git_common_directory.clone(),
            candidate_path: created.candidate_path,
            git_admin_path: created.git_admin_path,
            git_sha256: self.profile.git.sha256,
            git_version: self.profile.git_version.clone(),
            workspace_profile_sha256: self.profile_sha256,
            materialization_isolation_sha256: materialized.isolation_sha256,
            resolved_at_ms,
            commit_resolution: base.commit_receipt,
            tree_resolution: base.tree_receipt,
            worktree_add: created.add_receipt,
            materialization: materialized.materialization,
            clean_status: materialized.clean_status,
        })
    }

    /// Revalidate a retained candidate-creation receipt against current Git
    /// metadata before another runtime uses the worktree as its execution
    /// root. The candidate may contain expected source edits, but its detached
    /// HEAD, base tree, locked worktree registration, admin path, executable
    /// identities, and original materialization evidence must remain exact.
    pub fn verify_candidate_for_execution(
        &self,
        receipt: &GitCandidateReceipt,
        verified_at_ms: i64,
    ) -> Result<GitCandidateExecutionReceipt, GitWorkspaceError> {
        if receipt.version != RECEIPT_VERSION
            || !receipt.candidate_id.is_v7()
            || verified_at_ms < receipt.resolved_at_ms
            || receipt.repository_root != self.profile.repository_root
            || receipt.git_common_directory != self.git_common_directory
            || receipt.git_sha256 != self.profile.git.sha256
            || receipt.git_version != self.profile.git_version
            || receipt.workspace_profile_sha256 != self.profile_sha256
        {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        validate_revision(&receipt.requested_revision)?;
        let base_commit = parse_object_id(&receipt.base_commit)?;
        let base_tree = parse_object_id(&receipt.base_tree)?;
        let candidate_path = self.candidate_path(receipt.candidate_id)?;
        let git_admin_path = resolve_git_admin_path(&candidate_path, &self.git_common_directory)?;
        if receipt.candidate_path != candidate_path || receipt.git_admin_path != git_admin_path {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        #[cfg(windows)]
        let read_scope = self.scoped.as_ref().map(|binding| binding.prepare(&self.profile,
            super::git_preparation::NativeGitPreparationPhase::ReadOnly, receipt.candidate_id,
            candidate_path.clone(), Some(git_admin_path.clone()), None)).transpose()?;

        #[cfg(target_os = "linux")]
        let expected_materialization_isolation = GitProcessRunner::new(
            self.materialization_profile(&candidate_path, &git_admin_path),
            self.evidence,
        )?
        .isolation_profile_sha256();
        #[cfg(windows)]
        let expected_materialization_isolation = super::git_windows::policy_digest(
            &self.materialization_profile(&candidate_path, &git_admin_path),
        )?;
        if receipt.materialization_isolation_sha256 != expected_materialization_isolation {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        self.verify_creation_receipts(receipt, &base_commit, &base_tree)?;

        let candidate = path_text(&candidate_path)?;
        let head_commit = self.git_prepared(&[
            "-C",
            candidate,
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--verify",
            "--end-of-options",
            "HEAD^{commit}",
        ], "candidate.verify-head", #[cfg(windows)] read_scope.as_ref())?;
        if parse_object_id(&head_commit.text)? != base_commit {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        let head_tree = self.git_prepared(&[
            "-C",
            candidate,
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--verify",
            "--end-of-options",
            "HEAD^{tree}",
        ], "candidate.verify-tree", #[cfg(windows)] read_scope.as_ref())?;
        if parse_object_id(&head_tree.text)? != base_tree {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        let repository = path_text(&self.profile.repository_root)?;
        let worktree_list = self.git_prepared(&["-C", repository, "worktree", "list", "--porcelain"],
            "candidate.verify-registration", #[cfg(windows)] read_scope.as_ref())?;
        validate_live_worktree_registration(
            &worktree_list.text,
            &candidate_path,
            receipt.candidate_id,
            &base_commit,
        )?;

        let creation_receipt_sha256 = digest_json(&serde_json::to_value(receipt)?)?;
        let mut execution = GitCandidateExecutionReceipt {
            version: RECEIPT_VERSION,
            candidate_id: receipt.candidate_id,
            base_commit,
            base_tree,
            repository_root: self.profile.repository_root.clone(),
            git_common_directory: self.git_common_directory.clone(),
            candidate_path,
            git_admin_path,
            git_sha256: self.profile.git.sha256,
            git_version: self.profile.git_version.clone(),
            workspace_profile_sha256: self.profile_sha256,
            materialization_isolation_sha256: expected_materialization_isolation,
            creation_receipt_sha256,
            head_commit_evidence_sha256: head_commit.receipt.stdout_evidence_sha256,
            head_tree_evidence_sha256: head_tree.receipt.stdout_evidence_sha256,
            worktree_list_evidence_sha256: worktree_list.receipt.stdout_evidence_sha256,
            integrity_sha256: zero_digest(),
        };
        execution.integrity_sha256 = digest_json(&execution)?;
        Ok(execution)
    }

    fn verify_creation_receipts(
        &self,
        receipt: &GitCandidateReceipt,
        base_commit: &str,
        base_tree: &str,
    ) -> Result<(), GitWorkspaceError> {
        let repository = path_text(&self.profile.repository_root)?;
        let candidate = path_text(&receipt.candidate_path)?;
        let revision_expression = format!("{}^{{commit}}", receipt.requested_revision);
        let tree_expression = format!("{base_commit}^{{tree}}");
        let reason = format!("local-ai-candidate:{}", receipt.candidate_id);
        verify_git_command_receipt(
            self.evidence,
            &receipt.commit_resolution,
            &[
                "-C",
                repository,
                "rev-parse",
                "--verify",
                "--end-of-options",
                &revision_expression,
            ],
            Some(base_commit),
        )?;
        verify_git_command_receipt(
            self.evidence,
            &receipt.tree_resolution,
            &[
                "-C",
                repository,
                "rev-parse",
                "--verify",
                "--end-of-options",
                &tree_expression,
            ],
            Some(base_tree),
        )?;
        verify_git_command_receipt(
            self.evidence,
            &receipt.worktree_add,
            &[
                "-C",
                repository,
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "worktree",
                "add",
                "--detach",
                "--no-checkout",
                "--lock",
                "--reason",
                &reason,
                candidate,
                base_commit,
            ],
            None,
        )?;
        verify_creation_process_output(
            self.evidence,
            &self.profile,
            &receipt.candidate_path,
            receipt.materialization_isolation_sha256,
            &receipt.materialization,
        )?;
        verify_creation_process_output(
            self.evidence,
            &self.profile,
            &receipt.candidate_path,
            receipt.materialization_isolation_sha256,
            &receipt.clean_status,
        )?;
        if receipt.clean_status.stdout.total_bytes != 0
            || receipt.clean_status.stderr.total_bytes != 0
        {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        Ok(())
    }

    /// Capture candidate source as a private Git tree/commit without granting
    /// repository filters or candidate processes write access to the source
    /// repository's shared object database or refs.
    #[allow(clippy::too_many_lines)]
    pub fn seal_candidate(
        &self,
        candidate_id: ActionId,
        expected_base_commit: &str,
        expected_base_tree: &str,
        sealed_at_ms: i64,
    ) -> Result<GitCandidateSealReceipt, GitWorkspaceError> {
        let expected_base_commit = parse_object_id(expected_base_commit)?;
        let expected_base_tree = parse_object_id(expected_base_tree)?;
        if sealed_at_ms <= 0 {
            return Err(GitWorkspaceError::InvalidProfile("seal timestamp"));
        }
        verify_pinned_executable(&self.profile.git)?;
        let candidate_path = self.candidate_path(candidate_id)?;
        let git_admin_path = resolve_git_admin_path(&candidate_path, &self.git_common_directory)?;
        let private_object_directory = git_admin_path.join(PRIVATE_OBJECT_DIRECTORY);
        ensure_private_object_directory(&private_object_directory, &git_admin_path)?;
        let runner = self.candidate_runner(candidate_id, &candidate_path, &git_admin_path, "candidate.seal")?;
        let environment = self.snapshot_environment(&private_object_directory, sealed_at_ms)?;
        let head = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "rev-parse".into(),
                "--verify".into(),
                "--end-of-options".into(),
                "HEAD^{commit}".into(),
            ],
        )?;
        if process_object_id(self.evidence, &head)? != expected_base_commit {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        let head_tree = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "rev-parse".into(),
                "--verify".into(),
                "--end-of-options".into(),
                "HEAD^{tree}".into(),
            ],
        )?;
        if process_object_id(self.evidence, &head_tree)? != expected_base_tree {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        let index_update = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "-c".into(),
                "core.hooksPath=/dev/null".into(),
                "-c".into(),
                "core.fsmonitor=false".into(),
                "add".into(),
                "-A".into(),
                "--".into(),
            ],
        )?;
        let tree_write = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec!["write-tree".into()],
        )?;
        let candidate_tree = process_object_id(self.evidence, &tree_write)?;
        let working_tree_check = run_snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "diff".into(),
                "--quiet".into(),
                "--no-ext-diff".into(),
                "--no-textconv".into(),
                "--".into(),
            ],
        )?;
        if !process_passed(&working_tree_check) {
            return Err(GitWorkspaceError::CandidateChangedDuringSeal);
        }
        let untracked_check = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "ls-files".into(),
                "--others".into(),
                "--exclude-standard".into(),
                "-z".into(),
            ],
        )?;
        if untracked_check.stdout.total_bytes != 0 {
            return Err(GitWorkspaceError::CandidateChangedDuringSeal);
        }
        let message = format!("Local AI sealed candidate {candidate_id}");
        let commit_write = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "commit-tree".into(),
                candidate_tree.clone(),
                "-p".into(),
                expected_base_commit.clone(),
                "-m".into(),
                message,
            ],
        )?;
        let candidate_commit = process_object_id(self.evidence, &commit_write)?;
        let binary_diff = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "diff-tree".into(),
                "--binary".into(),
                "--full-index".into(),
                "--no-ext-diff".into(),
                "--no-textconv".into(),
                "--no-commit-id".into(),
                "-r".into(),
                expected_base_commit.clone(),
                candidate_commit.clone(),
            ],
        )?;
        if binary_diff.stdout.truncated {
            return Err(GitWorkspaceError::InvalidCandidateSnapshot);
        }
        Ok(GitCandidateSealReceipt {
            version: RECEIPT_VERSION,
            candidate_id,
            base_commit: expected_base_commit,
            base_tree: expected_base_tree,
            candidate_tree,
            candidate_commit,
            candidate_path,
            git_admin_path,
            private_object_directory,
            git_sha256: self.profile.git.sha256,
            git_version: self.profile.git_version.clone(),
            workspace_profile_sha256: self.profile_sha256,
            snapshot_isolation_sha256: runner.isolation_profile_sha256(),
            sealed_at_ms,
            index_update,
            tree_write,
            commit_write,
            working_tree_check,
            untracked_check,
            binary_diff_bytes: binary_diff.stdout.total_bytes,
            binary_diff_sha256: binary_diff.stdout.retained_sha256,
            binary_diff_evidence_sha256: binary_diff.stdout.retained_evidence_sha256,
            binary_diff,
        })
    }

    /// Prove that the current candidate source still matches a previously
    /// sealed private tree and commit.
    ///
    /// Ignored build outputs may exist. Tracked changes and non-ignored new
    /// source are included by `git add -A` and therefore change the tree.
    #[allow(clippy::too_many_lines)]
    pub fn attest_candidate(
        &self,
        candidate_id: ActionId,
        expected_base_commit: &str,
        expected_base_tree: &str,
        expected_candidate_tree: &str,
        expected_candidate_commit: &str,
        attested_at_ms: i64,
    ) -> Result<GitCandidateAttestationReceipt, GitWorkspaceError> {
        let expected_base_commit = parse_object_id(expected_base_commit)?;
        let expected_base_tree = parse_object_id(expected_base_tree)?;
        let expected_candidate_tree = parse_object_id(expected_candidate_tree)?;
        let expected_candidate_commit = parse_object_id(expected_candidate_commit)?;
        if attested_at_ms <= 0 {
            return Err(GitWorkspaceError::InvalidProfile("attestation timestamp"));
        }
        verify_pinned_executable(&self.profile.git)?;
        let candidate_path = self.candidate_path(candidate_id)?;
        let git_admin_path = resolve_git_admin_path(&candidate_path, &self.git_common_directory)?;
        let private_object_directory = git_admin_path.join(PRIVATE_OBJECT_DIRECTORY);
        validate_private_object_directory(&private_object_directory, &git_admin_path)?;
        let runner = self.candidate_runner(candidate_id, &candidate_path, &git_admin_path, "candidate.attest")?;
        let environment = self.snapshot_environment(&private_object_directory, attested_at_ms)?;

        let head_commit_resolution = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "rev-parse".into(),
                "--verify".into(),
                "--end-of-options".into(),
                "HEAD^{commit}".into(),
            ],
        )?;
        if process_object_id(self.evidence, &head_commit_resolution)? != expected_base_commit {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        let head_tree_resolution = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "rev-parse".into(),
                "--verify".into(),
                "--end-of-options".into(),
                "HEAD^{tree}".into(),
            ],
        )?;
        if process_object_id(self.evidence, &head_tree_resolution)? != expected_base_tree {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        let sealed_tree_resolution = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "rev-parse".into(),
                "--verify".into(),
                "--end-of-options".into(),
                format!("{expected_candidate_commit}^{{tree}}"),
            ],
        )?;
        if process_object_id(self.evidence, &sealed_tree_resolution)? != expected_candidate_tree {
            return Err(GitWorkspaceError::InvalidCandidateSnapshot);
        }
        let sealed_parent_resolution = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "rev-parse".into(),
                "--verify".into(),
                "--end-of-options".into(),
                format!("{expected_candidate_commit}^1"),
            ],
        )?;
        if process_object_id(self.evidence, &sealed_parent_resolution)? != expected_base_commit {
            return Err(GitWorkspaceError::InvalidCandidateSnapshot);
        }
        let index_update = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "-c".into(),
                "core.hooksPath=/dev/null".into(),
                "-c".into(),
                "core.fsmonitor=false".into(),
                "add".into(),
                "-A".into(),
                "--".into(),
            ],
        )?;
        let tree_write = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec!["write-tree".into()],
        )?;
        if process_object_id(self.evidence, &tree_write)? != expected_candidate_tree {
            return Err(GitWorkspaceError::CandidateChangedAfterSeal);
        }
        let working_tree_check = run_snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "diff".into(),
                "--quiet".into(),
                "--no-ext-diff".into(),
                "--no-textconv".into(),
                "--".into(),
            ],
        )?;
        if !process_passed(&working_tree_check) {
            return Err(GitWorkspaceError::CandidateChangedAfterSeal);
        }
        let untracked_check = snapshot_git(
            &runner,
            &environment,
            &candidate_path,
            vec![
                "ls-files".into(),
                "--others".into(),
                "--exclude-standard".into(),
                "-z".into(),
            ],
        )?;
        if untracked_check.stdout.total_bytes != 0 {
            return Err(GitWorkspaceError::CandidateChangedAfterSeal);
        }
        Ok(GitCandidateAttestationReceipt {
            version: RECEIPT_VERSION,
            candidate_id,
            base_commit: expected_base_commit,
            base_tree: expected_base_tree,
            candidate_tree: expected_candidate_tree,
            candidate_commit: expected_candidate_commit,
            candidate_path,
            git_admin_path,
            private_object_directory,
            git_sha256: self.profile.git.sha256,
            git_version: self.profile.git_version.clone(),
            workspace_profile_sha256: self.profile_sha256,
            attestation_isolation_sha256: runner.isolation_profile_sha256(),
            attested_at_ms,
            head_commit_resolution,
            head_tree_resolution,
            sealed_tree_resolution,
            sealed_parent_resolution,
            index_update,
            tree_write,
            working_tree_check,
            untracked_check,
        })
    }

    /// Publish a fully revalidated candidate to its own namespaced Git ref.
    ///
    /// This imports the private candidate objects through a verified offline
    /// bundle, then creates `refs/local-ai/verified/<candidate-id>` with an
    /// expected-missing compare-and-swap. It never updates the owner's branch,
    /// index, or working tree.
    ///
    /// # Errors
    ///
    /// Returns [`GitWorkspaceError`] when the verification bundle is stale,
    /// final source attestation fails, transfer packaging/import fails, or the
    /// namespaced reference cannot be created from an absent value.
    #[allow(clippy::too_many_lines)]
    pub fn promote_candidate(
        &self,
        verified: &ValidatedCandidateBundle,
        promoted_at_ms: i64,
    ) -> Result<GitCandidatePromotionReceipt, GitWorkspaceError> {
        let bundle = verified.bundle();
        if promoted_at_ms <= 0 || promoted_at_ms < bundle.created_at_ms {
            return Err(GitWorkspaceError::InvalidVerificationBundle);
        }
        self.evidence.verify(verified.sha256())?;
        let base_commit = parse_object_id(&bundle.base_commit)?;
        let base_tree = parse_object_id(&bundle.base_tree)?;
        let candidate_tree = parse_object_id(&bundle.candidate_tree)?;
        let candidate_commit = parse_object_id(&bundle.candidate_commit)?;
        let final_attestation = self.attest_candidate(
            bundle.candidate_id,
            &base_commit,
            &base_tree,
            &candidate_tree,
            &candidate_commit,
            promoted_at_ms,
        )?;

        let candidate_path = self.candidate_path(bundle.candidate_id)?;
        let git_admin_path = resolve_git_admin_path(&candidate_path, &self.git_common_directory)?;
        let private_object_directory = git_admin_path.join(PRIVATE_OBJECT_DIRECTORY);
        validate_private_object_directory(&private_object_directory, &git_admin_path)?;
        let transfer_repository = git_admin_path.join(PROMOTION_DIRECTORY);
        if fs::symlink_metadata(&transfer_repository).is_ok() {
            return Err(GitWorkspaceError::PromotionAlreadyStarted);
        }
        let runner = self.candidate_runner(bundle.candidate_id, &candidate_path, &git_admin_path, "candidate.promotion-transfer")?;
        let transfer_repository_init = snapshot_git(
            &runner,
            &BTreeMap::new(),
            &candidate_path,
            vec![
                "-c".into(),
                "core.hooksPath=/dev/null".into(),
                "init".into(),
                "--bare".into(),
                "--quiet".into(),
                format!("--object-format={}", self.object_format),
                path_text(&transfer_repository)?.into(),
            ],
        )?;
        validate_transfer_repository(&transfer_repository, &git_admin_path)?;
        let transfer_bundle = transfer_repository.join(PROMOTION_BUNDLE);
        let transfer_environment = promotion_environment(
            &transfer_repository,
            &private_object_directory,
            &self.git_common_directory.join("objects"),
        )?;
        let zero_object_id = "0".repeat(candidate_commit.len());
        let transfer_ref_create = snapshot_git(
            &runner,
            &transfer_environment,
            &candidate_path,
            vec![
                "update-ref".into(),
                "--no-deref".into(),
                "refs/heads/candidate".into(),
                candidate_commit.clone(),
                zero_object_id.clone(),
            ],
        )?;
        let bundle_range = format!("{base_commit}..refs/heads/candidate");
        let bundle_create = snapshot_git(
            &runner,
            &transfer_environment,
            &candidate_path,
            vec![
                "bundle".into(),
                "create".into(),
                "--quiet".into(),
                "--version=2".into(),
                path_text(&transfer_bundle)?.into(),
                bundle_range,
            ],
        )?;
        let bundle_metadata = fs::symlink_metadata(&transfer_bundle)?;
        if !bundle_metadata.is_file() || bundle_metadata.file_type().is_symlink() {
            return Err(GitWorkspaceError::InvalidCandidateSnapshot);
        }
        let bundle_evidence = self
            .evidence
            .put_reader(std::fs::File::open(&transfer_bundle)?)?;

        let repository = path_text(&self.profile.repository_root)?;
        let bundle_path = path_text(&transfer_bundle)?;
        #[cfg(windows)]
        let read_scope = self.scoped.as_ref().map(|binding| binding.prepare(&self.profile,
            super::git_preparation::NativeGitPreparationPhase::ReadOnly, bundle.candidate_id,
            candidate_path.clone(), Some(git_admin_path.clone()), None)).transpose()?;
        #[cfg(windows)]
        let import_scope = self.scoped.as_ref().map(|binding| binding.prepare(&self.profile,
            super::git_preparation::NativeGitPreparationPhase::PromotionImport, bundle.candidate_id,
            candidate_path.clone(), Some(git_admin_path.clone()), Some(verified.sha256()))).transpose()?;
        let bundle_verify = self
            .git_prepared(&[
                "-C",
                repository,
                "-c",
                "core.hooksPath=/dev/null",
                "bundle",
                "verify",
                bundle_path,
            ], "candidate.bundle-verify", #[cfg(windows)] read_scope.as_ref())?
            .receipt;
        let bundle_unbundle = self
            .git_prepared(&[
                "-C",
                repository,
                "-c",
                "core.hooksPath=/dev/null",
                "bundle",
                "unbundle",
                bundle_path,
            ], "candidate.bundle-import", #[cfg(windows)] import_scope.as_ref())?
            .receipt;
        let commit_expression = format!("{candidate_commit}^{{commit}}");
        let imported_commit = self.git(&[
            "-C",
            repository,
            "rev-parse",
            "--verify",
            "--end-of-options",
            &commit_expression,
        ])?;
        if parse_object_id(&imported_commit.text)? != candidate_commit {
            return Err(GitWorkspaceError::PublishedIdentityMismatch);
        }
        let tree_expression = format!("{candidate_commit}^{{tree}}");
        let imported_tree = self.git(&[
            "-C",
            repository,
            "rev-parse",
            "--verify",
            "--end-of-options",
            &tree_expression,
        ])?;
        if parse_object_id(&imported_tree.text)? != candidate_tree {
            return Err(GitWorkspaceError::PublishedIdentityMismatch);
        }
        let parent_expression = format!("{candidate_commit}^1");
        let imported_parent = self.git(&[
            "-C",
            repository,
            "rev-parse",
            "--verify",
            "--end-of-options",
            &parent_expression,
        ])?;
        if parse_object_id(&imported_parent.text)? != base_commit {
            return Err(GitWorkspaceError::PublishedIdentityMismatch);
        }

        let published_ref = format!("refs/local-ai/verified/{}", bundle.candidate_id);
        let reason = format!("local-ai verified candidate {}", bundle.candidate_id);
        let published_ref_create = self
            .git_prepared(&[
                "-C",
                repository,
                "-c",
                "core.hooksPath=/dev/null",
                "update-ref",
                "--no-deref",
                "--create-reflog",
                "-m",
                &reason,
                &published_ref,
                &candidate_commit,
                &zero_object_id,
            ], "candidate.publish-ref", #[cfg(windows)] import_scope.as_ref())?
            .receipt;
        let published_expression = format!("{published_ref}^{{commit}}");
        let published_resolution = self.git(&[
            "-C",
            repository,
            "rev-parse",
            "--verify",
            "--end-of-options",
            &published_expression,
        ])?;
        if parse_object_id(&published_resolution.text)? != candidate_commit {
            return Err(GitWorkspaceError::PublishedIdentityMismatch);
        }

        Ok(GitCandidatePromotionReceipt {
            version: RECEIPT_VERSION,
            candidate_id: bundle.candidate_id,
            base_commit,
            base_tree,
            candidate_tree,
            candidate_commit,
            verification_bundle_sha256: verified.sha256(),
            published_ref,
            object_format: self.object_format.clone(),
            transfer_repository,
            transfer_bundle,
            bundle_bytes: bundle_evidence.bytes,
            bundle_sha256: bundle_evidence.sha256,
            bundle_evidence_sha256: bundle_evidence.sha256,
            promoted_at_ms,
            final_attestation,
            transfer_repository_init,
            transfer_ref_create,
            bundle_create,
            bundle_verify,
            bundle_unbundle,
            imported_commit_resolution: imported_commit.receipt,
            imported_tree_resolution: imported_tree.receipt,
            imported_parent_resolution: imported_parent.receipt,
            published_ref_create,
            published_ref_resolution: published_resolution.receipt,
        })
    }

    fn resolve_base(&self, requested_revision: &str) -> Result<ResolvedBase, GitWorkspaceError> {
        let revision_expression = format!("{requested_revision}^{{commit}}");
        let commit_resolution = self.git(&[
            "-C",
            path_text(&self.profile.repository_root)?,
            "rev-parse",
            "--verify",
            "--end-of-options",
            &revision_expression,
        ])?;
        let commit = parse_object_id(&commit_resolution.text)?;
        let tree_expression = format!("{commit}^{{tree}}");
        let tree_resolution = self.git(&[
            "-C",
            path_text(&self.profile.repository_root)?,
            "rev-parse",
            "--verify",
            "--end-of-options",
            &tree_expression,
        ])?;
        let tree = parse_object_id(&tree_resolution.text)?;
        Ok(ResolvedBase {
            commit,
            tree,
            commit_receipt: commit_resolution.receipt,
            tree_receipt: tree_resolution.receipt,
        })
    }

    fn add_worktree(
        &self,
        candidate_id: ActionId,
        base_commit: &str,
    ) -> Result<CreatedWorktree, GitWorkspaceError> {
        let candidate_path = self
            .profile
            .candidates_root
            .join(format!("candidate-{candidate_id}"));
        if candidate_path.exists() {
            return Err(GitWorkspaceError::CandidateExists);
        }
        #[cfg(windows)]
        let create_scope = self.scoped.as_ref().map(|binding| binding.prepare(&self.profile,
            super::git_preparation::NativeGitPreparationPhase::CreateWorktree, candidate_id,
            candidate_path.clone(), None, None)).transpose()?;
        #[cfg(windows)]
        if let Some(preparation) = &create_scope {
            // The intent precedes this exact private directory creation. Git
            // accepts an empty destination, avoiding a writable parent grant.
            preparation.retain(&self.profile, self.evidence)?;
            local_ai_host::private_fs::create_directory(&candidate_path)?;
        }
        let reason = format!("local-ai-candidate:{candidate_id}");
        let worktree_add = self.git_prepared(&[
            "-C",
            path_text(&self.profile.repository_root)?,
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "worktree",
            "add",
            "--detach",
            "--no-checkout",
            "--lock",
            "--reason",
            &reason,
            path_text(&candidate_path)?,
            base_commit,
        ], "candidate.worktree-add", #[cfg(windows)] create_scope.as_ref())?;
        let candidate_path = candidate_path.canonicalize()?;
        if !candidate_path.starts_with(&self.profile.candidates_root) {
            return Err(GitWorkspaceError::InvalidGitAdminPath);
        }
        let git_admin_path = resolve_git_admin_path(&candidate_path, &self.git_common_directory)?;
        Ok(CreatedWorktree {
            candidate_path,
            git_admin_path,
            add_receipt: worktree_add.receipt,
        })
    }

    fn materialize(
        &self,
        candidate_id: ActionId,
        created: &CreatedWorktree,
        base_commit: &str,
    ) -> Result<MaterializedWorktree, GitWorkspaceError> {
        let runner = self.candidate_runner(candidate_id, &created.candidate_path, &created.git_admin_path, "candidate.materialize")?;
        let materialization = run_isolated_git(
            &runner,
            vec![
                "-C".to_owned(),
                path_text(&created.candidate_path)?.to_owned(),
                "-c".to_owned(),
                "core.hooksPath=/dev/null".to_owned(),
                "-c".to_owned(),
                "core.fsmonitor=false".to_owned(),
                "-c".to_owned(),
                "core.attributesFile=/dev/null".to_owned(),
                "reset".to_owned(),
                "--hard".to_owned(),
                base_commit.to_owned(),
            ],
        )?;
        if !process_passed(&materialization) {
            return Err(GitWorkspaceError::MaterializationFailed {
                summary: process_summary(&materialization),
            });
        }
        let clean_status = run_isolated_git(
            &runner,
            vec![
                "-C".to_owned(),
                path_text(&created.candidate_path)?.to_owned(),
                "-c".to_owned(),
                "core.hooksPath=/dev/null".to_owned(),
                "-c".to_owned(),
                "core.fsmonitor=false".to_owned(),
                "status".to_owned(),
                "--porcelain=v2".to_owned(),
                "-z".to_owned(),
                "--untracked-files=all".to_owned(),
            ],
        )?;
        if !process_passed(&clean_status)
            || clean_status.stdout.total_bytes != 0
            || clean_status.stderr.total_bytes != 0
        {
            return Err(GitWorkspaceError::CandidateNotClean {
                summary: process_summary(&clean_status),
            });
        }
        Ok(MaterializedWorktree {
            isolation_sha256: runner.isolation_profile_sha256(),
            materialization,
            clean_status,
        })
    }

    fn git(&self, arguments: &[&str]) -> Result<GitOutput, GitWorkspaceError> {
        run_git_command_bound(
            &self.profile,
            self.evidence,
            &self.profile.repository_root,
            arguments,
            "repository.read",
            #[cfg(windows)] self.scoped.as_ref(),
        )
    }

    fn git_prepared(&self, arguments: &[&str], phase: &str,
        #[cfg(windows)] preparation: Option<&super::git_preparation::NativeGitPreparation>,
    ) -> Result<GitOutput, GitWorkspaceError> {
        #[cfg(windows)]
        if let (Some(binding), Some(preparation)) = (&self.scoped, preparation) {
            let sha = preparation.retain(&self.profile, self.evidence)?;
            let spec = git_command_spec(&self.profile, &self.profile.repository_root, arguments);
            let (receipt, proof) = binding.execute(&self.profile, self.evidence, &spec, phase,
                preparation.directories(sha)?, &mut || false)?;
            return retain_git_command_output(self.evidence, arguments, receipt, Some(proof));
        }
        run_git_command_bound(&self.profile, self.evidence, &self.profile.repository_root,
            arguments, phase, #[cfg(windows)] self.scoped.as_ref())
    }

    fn candidate_runner(&self, candidate_id: ActionId, candidate: &Path, admin: &Path, phase: &str)
        -> Result<GitProcessRunner<'_>, GitWorkspaceError>
    {
        #[cfg(windows)]
        if let Some(binding) = &self.scoped {
            use super::git_preparation::NativeGitPreparationPhase as Phase;
            let operation = match phase {
                "candidate.materialize" => Phase::Materialize,
                "candidate.seal" => Phase::Seal,
                "candidate.attest" => Phase::Attest,
                "candidate.promotion-transfer" => Phase::PromotionTransfer,
                _ => return Err(GitWorkspaceError::InvalidProfile("unknown scoped Git candidate phase")),
            };
            let preparation = binding.prepare(&self.profile, operation, candidate_id,
                candidate.into(), Some(admin.into()), None)?;
            return GitProcessRunner::new_scoped(self.materialization_profile(candidate, admin),
                self.evidence, binding.clone(), self.profile.clone(), preparation, phase);
        }
        #[cfg(target_os = "linux")]
        let _ = (candidate_id, phase);
        GitProcessRunner::new(self.materialization_profile(candidate, admin), self.evidence)
    }

    #[cfg(target_os = "linux")]
    fn materialization_profile(
        &self,
        candidate_path: &Path,
        git_admin_path: &Path,
    ) -> ProcessSandboxProfile {
        let mut read_only_roots = self.profile.runtime_read_only_roots.clone();
        read_only_roots.push(self.profile.repository_root.clone());
        read_only_roots.push(self.git_common_directory.clone());
        ProcessSandboxProfile {
            version: 1,
            bubblewrap: self.profile.bubblewrap.clone(),
            sandbox_helper: self.profile.sandbox_helper.clone(),
            programs: BTreeMap::from([("git".to_owned(), self.profile.git.clone())]),
            pinned_runtime_trees: Vec::new(),
            workspace_root: candidate_path.to_owned(),
            read_only_roots,
            additional_writable_roots: vec![git_admin_path.to_owned()],
            root_symlinks: self.profile.root_symlinks.clone(),
            fixed_environment: self.profile.fixed_environment.clone(),
            landlock_abi: self.profile.landlock_abi,
            seccomp_profile: self.profile.seccomp_profile,
            maximum_timeout_ms: self.profile.materialization_timeout_ms,
            terminate_grace_ms: self.profile.terminate_grace_ms,
            maximum_stdout_bytes: self.profile.maximum_output_bytes,
            maximum_stderr_bytes: self.profile.maximum_output_bytes,
        }
    }

    #[cfg(windows)]
    fn materialization_profile(
        &self,
        candidate_path: &Path,
        git_admin_path: &Path,
    ) -> ProcessSandboxProfile {
        ProcessSandboxProfile {
            git: self.profile.git.clone(),
            workspace_root: candidate_path.to_owned(),
            git_admin_path: git_admin_path.to_owned(),
            repository_root: self.profile.repository_root.clone(),
            fixed_environment: self.profile.fixed_environment.clone(),
            mode: self.profile.mode,
            maximum_timeout_ms: self.profile.materialization_timeout_ms,
            terminate_grace_ms: self.profile.terminate_grace_ms,
            maximum_stdout_bytes: self.profile.maximum_output_bytes,
            maximum_stderr_bytes: self.profile.maximum_output_bytes,
        }
    }

    fn candidate_path(&self, candidate_id: ActionId) -> Result<PathBuf, GitWorkspaceError> {
        let expected = self
            .profile
            .candidates_root
            .join(format!("candidate-{candidate_id}"));
        let candidate = expected
            .canonicalize()
            .map_err(|_| GitWorkspaceError::CandidateIdentityMismatch)?;
        if candidate != expected || !candidate.starts_with(&self.profile.candidates_root) {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
        Ok(candidate)
    }

    fn snapshot_environment(
        &self,
        object_directory: &Path,
        sealed_at_ms: i64,
    ) -> Result<BTreeMap<String, String>, GitWorkspaceError> {
        let seconds = sealed_at_ms / 1000;
        let date = format!("@{seconds} +0000");
        Ok(BTreeMap::from([
            (
                "GIT_ALTERNATE_OBJECT_DIRECTORIES".into(),
                path_text(&self.git_common_directory.join("objects"))?.into(),
            ),
            ("GIT_AUTHOR_DATE".into(), date.clone()),
            ("GIT_AUTHOR_EMAIL".into(), "candidate@local.invalid".into()),
            ("GIT_AUTHOR_NAME".into(), "Local AI Candidate".into()),
            ("GIT_COMMITTER_DATE".into(), date),
            (
                "GIT_COMMITTER_EMAIL".into(),
                "candidate@local.invalid".into(),
            ),
            ("GIT_COMMITTER_NAME".into(), "Local AI Candidate".into()),
            (
                "GIT_OBJECT_DIRECTORY".into(),
                path_text(object_directory)?.into(),
            ),
            ("GIT_OPTIONAL_LOCKS".into(), "0".into()),
        ]))
    }
}

fn normalize_profile(profile: &mut GitWorkspaceProfile) -> Result<(), GitWorkspaceError> {
    if profile.version != PROFILE_VERSION
        || profile.git.name != "git"
        || profile.git_version.trim().is_empty()
        || profile.git_version.len() > 256
        || platform_profile_invalid(profile)
        || profile.setup_timeout_ms == 0
        || profile.setup_timeout_ms > 10 * 60 * 1_000
        || profile.materialization_timeout_ms == 0
        || profile.materialization_timeout_ms > 60 * 60 * 1_000
        || profile.terminate_grace_ms == 0
        || profile.terminate_grace_ms > 60_000
        || profile.maximum_output_bytes == 0
        || profile.maximum_output_bytes > 64 * 1024 * 1024
    {
        return Err(GitWorkspaceError::InvalidProfile("shape or limits"));
    }
    profile.repository_root = canonical_directory(&profile.repository_root)?;
    profile.candidates_root = canonical_directory(&profile.candidates_root)?;
    if profile
        .candidates_root
        .starts_with(&profile.repository_root)
        || profile
            .repository_root
            .starts_with(&profile.candidates_root)
    {
        return Err(GitWorkspaceError::InvalidProfile(
            "repository and candidate roots must be disjoint",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn platform_profile_invalid(profile: &GitWorkspaceProfile) -> bool {
    profile.runtime_read_only_roots.is_empty()
}
#[cfg(windows)]
fn platform_profile_invalid(profile: &GitWorkspaceProfile) -> bool {
    profile.mode == crate::process::WindowsAccessMode::Limited && profile.runtime_tree.is_none()
}

fn run_git_command(
    profile: &GitWorkspaceProfile,
    evidence: &EvidenceStore,
    current_directory: &Path,
    arguments: &[&str],
) -> Result<GitOutput, GitWorkspaceError> {
    run_git_command_bound(profile, evidence, current_directory, arguments, "repository.read", #[cfg(windows)] None)
}

fn run_git_command_bound(
    profile: &GitWorkspaceProfile,
    evidence: &EvidenceStore,
    current_directory: &Path,
    arguments: &[&str],
    phase: &str,
    #[cfg(windows)] scoped: Option<&super::git_scoped::WindowsGitScopedBinding>,
) -> Result<GitOutput, GitWorkspaceError> {
    verify_pinned_executable(&profile.git)?;
    let spec = git_command_spec(profile, current_directory, arguments);
    #[cfg(windows)]
    let (receipt, scoped_execution_evidence_sha256) = run_native_git_spec(profile, evidence, &spec, phase, scoped)?;
    #[cfg(target_os = "linux")]
    let receipt = { let _ = phase; BoundedChild::spawn(&spec)?.wait(&mut || false)? };
    retain_git_command_output(evidence, arguments, receipt, #[cfg(windows)] scoped_execution_evidence_sha256)
}

fn git_command_spec(profile: &GitWorkspaceProfile, current_directory: &Path, arguments: &[&str]) -> BoundedCommandSpec {
    let environment = profile
        .fixed_environment
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)))
        .collect();
    BoundedCommandSpec {
        program: profile.git.path.clone(),
        arguments: native_git_arguments(arguments),
        environment: native_git_environment(environment),
        current_directory: current_directory.to_owned(),
        timeout: Duration::from_millis(profile.setup_timeout_ms),
        terminate_grace: Duration::from_millis(profile.terminate_grace_ms),
        readiness_timeout: Duration::from_secs(1),
        readiness_prefix: None,
        max_stdout_bytes: profile.maximum_output_bytes,
        max_stderr_bytes: profile.maximum_output_bytes,
    }
}

fn retain_git_command_output(
    evidence: &EvidenceStore,
    arguments: &[&str],
    receipt: local_ai_isolation::BoundedCommandReceipt,
    #[cfg(windows)] scoped_execution_evidence_sha256: Option<Sha256Digest>,
) -> Result<GitOutput, GitWorkspaceError> {
    if receipt.stdout.truncated || receipt.stderr.truncated {
        return Err(GitWorkspaceError::MalformedGitOutput);
    }
    let stdout = receipt.stdout.retained_bytes();
    let stderr = receipt.stderr.retained_bytes();
    let stdout_evidence = evidence.put_bytes(&stdout)?;
    let stderr_evidence = evidence.put_bytes(&stderr)?;
    if receipt.termination != BoundedCommandTermination::Completed
        || receipt.exit_code != Some(0)
        || receipt.exit_signal.is_some()
    {
        return Err(GitWorkspaceError::GitCommandFailed {
            summary: String::from_utf8_lossy(&stderr).trim().to_owned(),
        });
    }
    let text =
        String::from_utf8(stdout.clone()).map_err(|_| GitWorkspaceError::MalformedGitOutput)?;
    Ok(GitOutput {
        text,
        receipt: GitCommandReceipt {
            #[cfg(windows)]
            scoped_execution_evidence_sha256,
            arguments: arguments.iter().map(|value| (*value).to_owned()).collect(),
            elapsed_ms: receipt.elapsed_ms,
            exit_code: receipt.exit_code.unwrap_or_default(),
            stdout_bytes: u64::try_from(stdout.len()).unwrap_or(u64::MAX),
            stdout_sha256: Sha256Digest::hash(&stdout),
            stdout_evidence_sha256: stdout_evidence.sha256,
            stderr_bytes: u64::try_from(stderr.len()).unwrap_or(u64::MAX),
            stderr_sha256: Sha256Digest::hash(&stderr),
            stderr_evidence_sha256: stderr_evidence.sha256,
        },
    })
}

#[cfg(windows)]
fn run_native_git_spec(
    profile: &GitWorkspaceProfile,
    evidence: &EvidenceStore,
    spec: &BoundedCommandSpec,
    phase: &str,
    scoped: Option<&super::git_scoped::WindowsGitScopedBinding>,
) -> Result<(local_ai_isolation::BoundedCommandReceipt, Option<Sha256Digest>), GitWorkspaceError> {
    if profile.mode == crate::process::WindowsAccessMode::Limited {
        let binding = scoped.ok_or(GitWorkspaceError::InvalidProfile("Limited Git requires its verified scoped executor"))?;
        let (receipt, proof) = binding.execute_readonly(profile, evidence, spec, phase)?;
        Ok((receipt, Some(proof)))
    } else {
        Ok((BoundedChild::spawn(spec)?.wait(&mut || false)?, None))
    }
}

fn run_isolated_git(
    runner: &GitProcessRunner<'_>,
    arguments: Vec<String>,
) -> Result<ProcessRunOutput, GitWorkspaceError> {
    let request = ProcessRunRequest {
        program: "git".to_owned(),
        arguments,
        working_directory: None,
        environment: BTreeMap::new(),
        timeout_ms: runner.profile().maximum_timeout_ms,
    };
    Ok(runner.run(&request, &mut || false)?)
}

fn run_snapshot_git(
    runner: &GitProcessRunner<'_>,
    environment: &BTreeMap<String, String>,
    candidate_path: &Path,
    mut arguments: Vec<String>,
) -> Result<ProcessRunOutput, GitWorkspaceError> {
    let mut qualified = vec!["-C".to_owned(), path_text(candidate_path)?.to_owned()];
    qualified.append(&mut arguments);
    let request = ProcessRunRequest {
        program: "git".to_owned(),
        arguments: qualified,
        working_directory: None,
        environment: environment.clone(),
        timeout_ms: runner.profile().maximum_timeout_ms,
    };
    Ok(runner.run(&request, &mut || false)?)
}

fn snapshot_git(
    runner: &GitProcessRunner<'_>,
    environment: &BTreeMap<String, String>,
    candidate_path: &Path,
    arguments: Vec<String>,
) -> Result<ProcessRunOutput, GitWorkspaceError> {
    let output = run_snapshot_git(runner, environment, candidate_path, arguments)?;
    if !process_passed(&output) || output.stdout.truncated || output.stderr.truncated {
        return Err(GitWorkspaceError::SnapshotFailed {
            summary: process_summary(&output),
        });
    }
    Ok(output)
}

fn process_object_id(
    evidence: &EvidenceStore,
    output: &ProcessRunOutput,
) -> Result<String, GitWorkspaceError> {
    if output.stdout.truncated {
        return Err(GitWorkspaceError::MalformedGitOutput);
    }
    let receipt = evidence.verify(output.stdout.retained_evidence_sha256)?;
    let bytes = fs::read(receipt.path)?;
    let text = String::from_utf8(bytes).map_err(|_| GitWorkspaceError::MalformedGitOutput)?;
    parse_object_id(&text)
}

fn process_passed(output: &ProcessRunOutput) -> bool {
    output.termination == "completed" && output.exit_code == Some(0) && output.exit_signal.is_none()
}

fn process_summary(output: &ProcessRunOutput) -> String {
    format!(
        "termination={} exit_code={:?} signal={:?} stdout={}{} stderr={}{}",
        output.termination,
        output.exit_code,
        output.exit_signal,
        output.stdout.head_text,
        output.stdout.tail_text,
        output.stderr.head_text,
        output.stderr.tail_text,
    )
}

fn verify_git_command_receipt(
    evidence: &EvidenceStore,
    receipt: &GitCommandReceipt,
    expected_arguments: &[&str],
    expected_object_id: Option<&str>,
) -> Result<(), GitWorkspaceError> {
    if receipt.exit_code != 0
        || receipt.arguments
            != expected_arguments
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
    {
        return Err(GitWorkspaceError::CandidateIdentityMismatch);
    }
    let stdout = verify_retained_bytes(
        evidence,
        receipt.stdout_evidence_sha256,
        receipt.stdout_sha256,
        receipt.stdout_bytes,
    )?;
    let _stderr = verify_retained_bytes(
        evidence,
        receipt.stderr_evidence_sha256,
        receipt.stderr_sha256,
        receipt.stderr_bytes,
    )?;
    if let Some(expected) = expected_object_id {
        let text = String::from_utf8(stdout).map_err(|_| GitWorkspaceError::MalformedGitOutput)?;
        if parse_object_id(&text)? != expected {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
    }
    Ok(())
}

fn verify_creation_process_output(
    evidence: &EvidenceStore,
    profile: &GitWorkspaceProfile,
    candidate_path: &Path,
    expected_isolation_sha256: Sha256Digest,
    output: &ProcessRunOutput,
) -> Result<(), GitWorkspaceError> {
    if !process_passed(output)
        || output.program != "git"
        || output.program_path != profile.git.path
        || output.program_sha256 != profile.git.sha256
        || process_backend_identity_mismatch(output, profile)
        || output.isolation_profile_sha256 != expected_isolation_sha256
        || output.working_directory != candidate_path
        || output.forced_kill
        || output.stdout.truncated
        || output.stderr.truncated
        || output.stdout.total_bytes != output.stdout.retained_bytes
        || output.stderr.total_bytes != output.stderr.retained_bytes
    {
        return Err(GitWorkspaceError::CandidateIdentityMismatch);
    }
    verify_retained_bytes(
        evidence,
        output.stdout.retained_evidence_sha256,
        output.stdout.retained_sha256,
        output.stdout.retained_bytes,
    )?;
    verify_retained_bytes(
        evidence,
        output.stderr.retained_evidence_sha256,
        output.stderr.retained_sha256,
        output.stderr.retained_bytes,
    )?;
    Ok(())
}

fn verify_retained_bytes(
    evidence: &EvidenceStore,
    evidence_sha256: Sha256Digest,
    expected_sha256: Sha256Digest,
    expected_bytes: u64,
) -> Result<Vec<u8>, GitWorkspaceError> {
    if evidence_sha256 != expected_sha256 {
        return Err(GitWorkspaceError::CandidateIdentityMismatch);
    }
    let retained = evidence.verify(evidence_sha256)?;
    if retained.bytes != expected_bytes {
        return Err(GitWorkspaceError::CandidateIdentityMismatch);
    }
    let bytes = fs::read(retained.path)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != expected_bytes
        || Sha256Digest::hash(&bytes) != expected_sha256
    {
        return Err(GitWorkspaceError::CandidateIdentityMismatch);
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn process_backend_identity_mismatch(
    output: &ProcessRunOutput,
    profile: &GitWorkspaceProfile,
) -> bool {
    output.bubblewrap_sha256 != profile.bubblewrap.sha256
        || output.sandbox_helper_sha256 != profile.sandbox_helper.sha256
}
#[cfg(windows)]
fn process_backend_identity_mismatch(
    output: &ProcessRunOutput,
    profile: &GitWorkspaceProfile,
) -> bool {
    output.execution_host != "windows" || output.mode != profile.mode
}

fn validate_live_worktree_registration(
    porcelain: &str,
    candidate_path: &Path,
    candidate_id: ActionId,
    base_commit: &str,
) -> Result<(), GitWorkspaceError> {
    let candidate_path = path_text(candidate_path)?;
    if candidate_path
        .bytes()
        .any(|byte| matches!(byte, b'\n' | b'\r' | b'\0'))
    {
        return Err(GitWorkspaceError::CandidateIdentityMismatch);
    }
    if porcelain.contains(['\r', '\0']) {
        return Err(GitWorkspaceError::MalformedGitOutput);
    }
    let expected_path = format!("worktree {candidate_path}");
    let expected_head = format!("HEAD {base_commit}");
    let expected_lock = format!("locked local-ai-candidate:{candidate_id}");
    let mut matches = 0_u8;
    for record in porcelain.split("\n\n") {
        let fields = record.lines().collect::<Vec<_>>();
        if !worktree_path_matches(fields.first().copied(), &expected_path, candidate_path) {
            continue;
        }
        matches = matches.saturating_add(1);
        if fields
            .iter()
            .filter(|field| **field == expected_head)
            .count()
            != 1
            || fields.iter().filter(|field| **field == "detached").count() != 1
            || fields
                .iter()
                .filter(|field| **field == expected_lock)
                .count()
                != 1
            || fields.iter().any(|field| field.starts_with("prunable"))
        {
            return Err(GitWorkspaceError::CandidateIdentityMismatch);
        }
    }
    if matches != 1 {
        return Err(GitWorkspaceError::CandidateIdentityMismatch);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn worktree_path_matches(observed: Option<&str>, expected: &str, _candidate: &str) -> bool {
    observed == Some(expected)
}
#[cfg(windows)]
fn worktree_path_matches(observed: Option<&str>, _expected: &str, candidate: &str) -> bool {
    observed
        .and_then(|value| value.strip_prefix("worktree "))
        .and_then(|path| Path::new(path).canonicalize().ok())
        .is_some_and(|path| path == Path::new(candidate))
}

fn validate_revision(value: &str) -> Result<(), GitWorkspaceError> {
    if value.is_empty()
        || value.len() > MAX_REVISION_BYTES
        || value.starts_with('-')
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(GitWorkspaceError::InvalidRevision);
    }
    Ok(())
}

fn parse_object_id(value: &str) -> Result<String, GitWorkspaceError> {
    let value = single_line(value)?;
    if !matches!(value.len(), 40 | 64)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(GitWorkspaceError::MalformedGitOutput);
    }
    Ok(value.to_owned())
}

fn single_line(value: &str) -> Result<&str, GitWorkspaceError> {
    let value = value.strip_suffix('\n').unwrap_or(value);
    if value.is_empty() || value.contains(['\n', '\r', '\0']) {
        return Err(GitWorkspaceError::MalformedGitOutput);
    }
    Ok(value)
}

fn resolve_git_admin_path(candidate: &Path, common: &Path) -> Result<PathBuf, GitWorkspaceError> {
    let metadata = fs::symlink_metadata(candidate.join(".git"))?;
    if !metadata.is_file() || metadata.len() > 4_096 {
        return Err(GitWorkspaceError::InvalidGitAdminPath);
    }
    let contents = fs::read_to_string(candidate.join(".git"))?;
    let value = contents
        .strip_prefix("gitdir: ")
        .and_then(|value| value.strip_suffix('\n'))
        .ok_or(GitWorkspaceError::InvalidGitAdminPath)?;
    let unresolved = PathBuf::from(value);
    let path = if unresolved.is_absolute() {
        unresolved
    } else {
        candidate.join(unresolved)
    }
    .canonicalize()?;
    let worktrees = common.join("worktrees").canonicalize()?;
    if !path.is_dir() || !path.starts_with(&worktrees) {
        return Err(GitWorkspaceError::InvalidGitAdminPath);
    }
    Ok(path)
}

fn canonical_directory(path: &Path) -> Result<PathBuf, GitWorkspaceError> {
    let canonical = path.canonicalize()?;
    if canonical != path || !canonical.is_dir() {
        return Err(GitWorkspaceError::InvalidProfile(
            "directory path must be exact and canonical",
        ));
    }
    Ok(canonical)
}

fn ensure_private_object_directory(
    path: &Path,
    git_admin_path: &Path,
) -> Result<(), GitWorkspaceError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Ok(_) => return Err(GitWorkspaceError::InvalidCandidateSnapshot),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => fs::create_dir(path)?,
        Err(error) => return Err(error.into()),
    }
    let canonical = path.canonicalize()?;
    if canonical != path || !canonical.starts_with(git_admin_path) {
        return Err(GitWorkspaceError::InvalidCandidateSnapshot);
    }
    Ok(())
}

fn validate_private_object_directory(
    path: &Path,
    git_admin_path: &Path,
) -> Result<(), GitWorkspaceError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(GitWorkspaceError::InvalidCandidateSnapshot);
    }
    let canonical = path.canonicalize()?;
    if canonical != path || !canonical.starts_with(git_admin_path) {
        return Err(GitWorkspaceError::InvalidCandidateSnapshot);
    }
    Ok(())
}

fn validate_transfer_repository(
    path: &Path,
    git_admin_path: &Path,
) -> Result<(), GitWorkspaceError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(GitWorkspaceError::InvalidCandidateSnapshot);
    }
    let canonical = path.canonicalize()?;
    if canonical != path || !canonical.starts_with(git_admin_path) {
        return Err(GitWorkspaceError::InvalidCandidateSnapshot);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn promotion_environment(
    transfer_repository: &Path,
    private_objects: &Path,
    common_objects: &Path,
) -> Result<BTreeMap<String, String>, GitWorkspaceError> {
    let transfer_repository = path_text(transfer_repository)?;
    let private_objects = path_text(private_objects)?;
    let common_objects = path_text(common_objects)?;
    if [transfer_repository, private_objects, common_objects]
        .iter()
        .any(|path| path.contains([':', '\n', '\r', '\0']))
    {
        return Err(GitWorkspaceError::InvalidProfile(
            "promotion paths cannot contain Git alternate separators",
        ));
    }
    Ok(BTreeMap::from([
        (
            "GIT_ALTERNATE_OBJECT_DIRECTORIES".into(),
            format!("{private_objects}:{common_objects}"),
        ),
        ("GIT_DIR".into(), transfer_repository.into()),
        ("GIT_OPTIONAL_LOCKS".into(), "0".into()),
    ]))
}

fn path_text(path: &Path) -> Result<&str, GitWorkspaceError> {
    path.to_str()
        .filter(|value| !value.as_bytes().contains(&0))
        .ok_or(GitWorkspaceError::InvalidProfile("path must be UTF-8"))
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, GitWorkspaceError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[cfg(target_os = "linux")]
fn isolation_digest(
    profile: &GitWorkspaceProfile,
    git_common_directory: &Path,
) -> Result<Sha256Digest, GitWorkspaceError> {
    #[derive(Serialize)]
    struct IsolationIdentity<'a> {
        version: u32,
        git: &'a crate::PinnedExecutable,
        bubblewrap: &'a crate::PinnedExecutable,
        sandbox_helper: &'a crate::PinnedExecutable,
        repository_root: &'a Path,
        candidates_root: &'a Path,
        git_common_directory: &'a Path,
        runtime_read_only_roots: &'a [PathBuf],
        root_symlinks: &'a BTreeMap<PathBuf, PathBuf>,
        landlock_abi: local_ai_isolation::LandlockAbi,
        seccomp_profile: local_ai_isolation::SeccompProfile,
    }
    digest_json(&IsolationIdentity {
        version: profile.version,
        git: &profile.git,
        bubblewrap: &profile.bubblewrap,
        sandbox_helper: &profile.sandbox_helper,
        repository_root: &profile.repository_root,
        candidates_root: &profile.candidates_root,
        git_common_directory,
        runtime_read_only_roots: &profile.runtime_read_only_roots,
        root_symlinks: &profile.root_symlinks,
        landlock_abi: profile.landlock_abi,
        seccomp_profile: profile.seccomp_profile,
    })
}

#[cfg(test)]
mod tests {
    use super::{GitWorkspaceError, parse_object_id, validate_revision};

    #[test]
    fn revision_and_object_identity_are_bounded() {
        assert!(validate_revision("HEAD").is_ok());
        assert!(validate_revision("refs/heads/main").is_ok());
        assert!(matches!(
            validate_revision("--upload-pack=bad"),
            Err(GitWorkspaceError::InvalidRevision)
        ));
        assert!(parse_object_id(&format!("{}\n", "a".repeat(40))).is_ok());
        assert!(parse_object_id(&"A".repeat(40)).is_err());
        assert!(parse_object_id(&"a".repeat(39)).is_err());
    }
}

#[cfg(target_os = "linux")]
fn native_git_arguments(arguments: &[&str]) -> Vec<OsString> {
    arguments.iter().map(OsString::from).collect()
}
#[cfg(windows)]
fn native_git_arguments(arguments: &[&str]) -> Vec<OsString> {
    arguments
        .iter()
        .map(|arg| OsString::from(super::git_windows::native_argument(arg)))
        .collect()
}
#[cfg(target_os = "linux")]
fn native_git_environment(
    environment: BTreeMap<OsString, OsString>,
) -> BTreeMap<OsString, OsString> {
    environment
}
#[cfg(windows)]
fn native_git_environment(
    environment: BTreeMap<OsString, OsString>,
) -> BTreeMap<OsString, OsString> {
    super::git_windows::native_environment(environment)
}
#[cfg(windows)]
fn promotion_environment(
    transfer_repository: &Path,
    private_objects: &Path,
    common_objects: &Path,
) -> Result<BTreeMap<String, String>, GitWorkspaceError> {
    let values = [transfer_repository, private_objects, common_objects]
        .map(|path| path_text(path).map(super::git_windows::native_argument));
    let [transfer, private, common] = values;
    let (transfer, private, common) = (transfer?, private?, common?);
    if [&transfer, &private, &common]
        .iter()
        .any(|path| path.contains([';', '\n', '\r', '\0']))
    {
        return Err(GitWorkspaceError::InvalidProfile(
            "promotion paths cannot contain Git alternate separators",
        ));
    }
    Ok(BTreeMap::from([
        (
            "GIT_ALTERNATE_OBJECT_DIRECTORIES".into(),
            format!("{private};{common}"),
        ),
        ("GIT_DIR".into(), transfer),
        ("GIT_OPTIONAL_LOCKS".into(), "0".into()),
    ]))
}
#[cfg(windows)]
fn isolation_digest(
    profile: &GitWorkspaceProfile,
    git_common_directory: &Path,
) -> Result<Sha256Digest, GitWorkspaceError> {
    digest_json(&("native-windows-git-full-v1", profile, git_common_directory))
}

#[cfg(all(test, windows))]
mod windows_path_tests {
    use super::*;
    #[test]
    fn git_for_windows_worktree_spelling_resolves_to_canonical_evidence_path() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("candidate Ω");
        fs::create_dir(&directory).unwrap();
        let canonical = directory.canonicalize().unwrap();
        let native = local_ai_host::shell_path(&canonical)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let observed = format!("worktree {native}");
        assert!(worktree_path_matches(
            Some(&observed),
            "unused",
            path_text(&canonical).unwrap()
        ));
        let other = root.path().join("other");
        fs::create_dir(&other).unwrap();
        assert!(!worktree_path_matches(
            Some(&observed),
            "unused",
            path_text(&other.canonicalize().unwrap()).unwrap()
        ));
    }
    #[test]
    fn native_alternates_use_semicolon_and_preserve_drive_colons() {
        let environment = promotion_environment(
            Path::new(r"F:\transfer"),
            Path::new(r"F:\private"),
            Path::new(r"D:\common"),
        )
        .unwrap();
        assert_eq!(
            environment["GIT_ALTERNATE_OBJECT_DIRECTORIES"],
            r"F:\private;D:\common"
        );
        assert!(
            promotion_environment(
                Path::new(r"F:\transfer"),
                Path::new(r"F:\private;injected"),
                Path::new(r"D:\common")
            )
            .is_err()
        );
    }
}
