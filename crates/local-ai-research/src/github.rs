use crate::contract::{SearchCandidate, SourceQuality};
use crate::fetch::{AddressResolver, BoundedHttpReader, HttpTransport};
use crate::snapshot::{ContentKind, SourceSnapshot, retain_snapshot};
use local_ai_core::Sha256Digest;
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::BTreeSet;
use thiserror::Error;
use url::Url;

const ALGORITHM_REVISION: &str = "github-rest-contents-question-ranked-readme-v1";
const MAX_API_REQUESTS: u16 = 2;
const MAX_ROOT_ENTRIES: usize = 100;
const MAX_API_SNAPSHOT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_FAILURE_DETAIL_BYTES: usize = 4 * 1024;
const TARGET_ALGORITHM_REVISION: &str = "github-question-target-commit-tree-v1";
const MAX_TARGET_REPOSITORIES: usize = 4;
const MAX_TREE_ENTRIES: usize = 100_000;
const TARGET_PROVIDER: &str = "github-question-target-tree-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryExplorationOutcome {
    CandidateDiscovered,
    NoRelevantDirectory,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryTargetOutcome {
    CandidateDiscovered,
    NoMatchingFile,
    Failed,
}

/// Deterministic evidence that an explicit `owner/repository` reference in the
/// question was resolved through GitHub's public tree API. This route avoids
/// depending on whether a metasearch provider happens to honor `site:` syntax.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepositoryTargetReceipt {
    pub algorithm_revision: String,
    pub outcome: RepositoryTargetOutcome,
    pub repository_url: String,
    pub request_question_sha256: Sha256Digest,
    pub maximum_api_requests: u16,
    pub maximum_tree_entries: u32,
    pub observed_tree_entries: u32,
    pub tree_truncated: bool,
    pub selected_path: Option<String>,
    pub api_snapshots: Vec<SourceSnapshot>,
    pub candidate: Option<SearchCandidate>,
    pub failure_detail: Option<String>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Serialize)]
struct RepositoryTargetPayload<'a> {
    algorithm_revision: &'a str,
    outcome: RepositoryTargetOutcome,
    repository_url: &'a str,
    request_question_sha256: Sha256Digest,
    maximum_api_requests: u16,
    maximum_tree_entries: u32,
    observed_tree_entries: u32,
    tree_truncated: bool,
    selected_path: &'a Option<String>,
    api_snapshots: &'a [SourceSnapshot],
    candidate: &'a Option<SearchCandidate>,
    failure_detail: &'a Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepositoryExplorationReceipt {
    pub algorithm_revision: String,
    pub outcome: RepositoryExplorationOutcome,
    pub repository_url: String,
    pub repository_source_sha256: Sha256Digest,
    pub request_question_sha256: Sha256Digest,
    pub maximum_api_requests: u16,
    pub maximum_root_entries: u16,
    pub observed_root_entries: u16,
    pub root_entries_truncated: bool,
    pub selected_directory: Option<String>,
    pub api_snapshots: Vec<SourceSnapshot>,
    pub candidate: Option<SearchCandidate>,
    pub failure_detail: Option<String>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Serialize)]
struct RepositoryExplorationPayload<'a> {
    algorithm_revision: &'a str,
    outcome: RepositoryExplorationOutcome,
    repository_url: &'a str,
    repository_source_sha256: Sha256Digest,
    request_question_sha256: Sha256Digest,
    maximum_api_requests: u16,
    maximum_root_entries: u16,
    observed_root_entries: u16,
    root_entries_truncated: bool,
    selected_directory: &'a Option<String>,
    api_snapshots: &'a [SourceSnapshot],
    candidate: &'a Option<SearchCandidate>,
    failure_detail: &'a Option<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct GitHubRepository {
    owner: String,
    name: String,
}

#[derive(Clone, Debug, Deserialize)]
struct GitHubTree {
    sha: String,
    #[serde(default)]
    tree: Vec<GitHubTreeEntry>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct GitHubCommit {
    sha: String,
    html_url: String,
}

impl GitHubCommit {
    fn canonical_repository(&self) -> Result<GitHubRepository, RepositoryExplorationError> {
        let url = Url::parse(&self.html_url).map_err(|error| {
            RepositoryExplorationError::InvalidApiResponse(format!(
                "invalid canonical commit URL: {error}"
            ))
        })?;
        if url.scheme() != "https"
            || url.host_str() != Some("github.com")
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(RepositoryExplorationError::InvalidApiResponse(
                "canonical commit URL is outside the fixed GitHub origin".into(),
            ));
        }
        let segments = url
            .path_segments()
            .ok_or_else(|| {
                RepositoryExplorationError::InvalidApiResponse(
                    "canonical commit URL has no path".into(),
                )
            })?
            .collect::<Vec<_>>();
        if segments.len() != 4 || segments[2] != "commit" || segments[3] != self.sha {
            return Err(RepositoryExplorationError::InvalidApiResponse(
                "canonical commit URL does not match the retained commit identity".into(),
            ));
        }
        GitHubRepository::from_parts(segments[0], segments[1]).ok_or_else(|| {
            RepositoryExplorationError::InvalidApiResponse(
                "canonical commit URL has an invalid repository identity".into(),
            )
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
struct GitHubTreeEntry {
    path: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    size: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct GitHubContentEntry {
    name: String,
    path: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    sha: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    download_url: Option<String>,
}

impl RepositoryExplorationReceipt {
    pub fn verify_integrity(
        &self,
        store: &EvidenceStore,
        question: &str,
    ) -> Result<(), RepositoryExplorationError> {
        if self.algorithm_revision != ALGORITHM_REVISION
            || self.maximum_api_requests != MAX_API_REQUESTS
            || self.maximum_root_entries != u16::try_from(MAX_ROOT_ENTRIES).unwrap_or(u16::MAX)
            || self.api_snapshots.len() > usize::from(MAX_API_REQUESTS)
            || self.observed_root_entries > self.maximum_root_entries
            || self.request_question_sha256 != Sha256Digest::hash(question.as_bytes())
        {
            return Err(RepositoryExplorationError::InvalidReceipt(
                "fixed bounds or question identity changed".into(),
            ));
        }
        let repository = GitHubRepository::parse(&self.repository_url).ok_or_else(|| {
            RepositoryExplorationError::InvalidReceipt("invalid repository root".into())
        })?;
        store.verify(self.repository_source_sha256)?;
        for snapshot in &self.api_snapshots {
            verify_api_snapshot(store, snapshot)?;
        }
        if self
            .failure_detail
            .as_ref()
            .is_some_and(|detail| detail.is_empty() || detail.len() > MAX_FAILURE_DETAIL_BYTES)
        {
            return Err(RepositoryExplorationError::InvalidReceipt(
                "malformed failure detail".into(),
            ));
        }

        self.verify_outcome(store, question, &repository)?;

        if self.integrity_sha256 != self.rebuild_integrity()? {
            return Err(RepositoryExplorationError::InvalidReceipt(
                "integrity digest changed".into(),
            ));
        }
        Ok(())
    }

    fn verify_outcome(
        &self,
        store: &EvidenceStore,
        question: &str,
        repository: &GitHubRepository,
    ) -> Result<(), RepositoryExplorationError> {
        match self.outcome {
            RepositoryExplorationOutcome::CandidateDiscovered => {
                if self.api_snapshots.len() != 2
                    || self.failure_detail.is_some()
                    || self.selected_directory.is_none()
                    || self.candidate.is_none()
                {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "successful exploration has incomplete evidence".into(),
                    ));
                }
                let entries = read_root_entries(store, &self.api_snapshots[0])?;
                verify_root_observation(self, &entries)?;
                let selected = select_directory(&entries, question).ok_or_else(|| {
                    RepositoryExplorationError::InvalidReceipt(
                        "selected directory cannot be rebuilt".into(),
                    )
                })?;
                if Some(&selected.path) != self.selected_directory.as_ref() {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "selected directory changed".into(),
                    ));
                }
                let expected_root_url = repository.root_api_url()?;
                let expected_readme_url = repository.directory_readme_api_url(&selected.path)?;
                verify_snapshot_url(&self.api_snapshots[0], &expected_root_url)?;
                verify_snapshot_url(&self.api_snapshots[1], &expected_readme_url)?;
                let metadata = read_metadata(store, &self.api_snapshots[1])?;
                let rebuilt = repository.candidate_from_metadata(&selected.path, &metadata)?;
                if Some(&rebuilt) != self.candidate.as_ref() {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "discovered candidate changed".into(),
                    ));
                }
            }
            RepositoryExplorationOutcome::NoRelevantDirectory => {
                if self.api_snapshots.len() != 1
                    || self.failure_detail.is_some()
                    || self.selected_directory.is_some()
                    || self.candidate.is_some()
                {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "no-match exploration has inconsistent fields".into(),
                    ));
                }
                let entries = read_root_entries(store, &self.api_snapshots[0])?;
                verify_root_observation(self, &entries)?;
                if select_directory(&entries, question).is_some() {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "no-match outcome is not rebuildable".into(),
                    ));
                }
                verify_snapshot_url(&self.api_snapshots[0], &repository.root_api_url()?)?;
            }
            RepositoryExplorationOutcome::Failed => {
                if self.failure_detail.is_none() || self.candidate.is_some() {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "failed exploration lacks a typed failure".into(),
                    ));
                }
                if let Some(root) = self.api_snapshots.first() {
                    verify_snapshot_url(root, &repository.root_api_url()?)?;
                }
                if let (Some(directory), Some(readme)) =
                    (&self.selected_directory, self.api_snapshots.get(1))
                {
                    verify_snapshot_url(readme, &repository.directory_readme_api_url(directory)?)?;
                }
            }
        }

        Ok(())
    }

    fn rebuild_integrity(&self) -> Result<Sha256Digest, RepositoryExplorationError> {
        let payload = RepositoryExplorationPayload {
            algorithm_revision: &self.algorithm_revision,
            outcome: self.outcome,
            repository_url: &self.repository_url,
            repository_source_sha256: self.repository_source_sha256,
            request_question_sha256: self.request_question_sha256,
            maximum_api_requests: self.maximum_api_requests,
            maximum_root_entries: self.maximum_root_entries,
            observed_root_entries: self.observed_root_entries,
            root_entries_truncated: self.root_entries_truncated,
            selected_directory: &self.selected_directory,
            api_snapshots: &self.api_snapshots,
            candidate: &self.candidate,
            failure_detail: &self.failure_detail,
        };
        serde_json::to_vec(&payload)
            .map(|bytes| Sha256Digest::hash(&bytes))
            .map_err(RepositoryExplorationError::Serialize)
    }
}

impl RepositoryTargetReceipt {
    pub fn verify_integrity(
        &self,
        store: &EvidenceStore,
        question: &str,
    ) -> Result<(), RepositoryExplorationError> {
        if self.algorithm_revision != TARGET_ALGORITHM_REVISION
            || self.maximum_api_requests != 2
            || self.maximum_tree_entries != u32::try_from(MAX_TREE_ENTRIES).unwrap_or(u32::MAX)
            || self.api_snapshots.len() > 2
            || self.observed_tree_entries > self.maximum_tree_entries
            || self.request_question_sha256 != Sha256Digest::hash(question.as_bytes())
        {
            return Err(RepositoryExplorationError::InvalidReceipt(
                "fixed target bounds or question identity changed".into(),
            ));
        }
        let repository = GitHubRepository::parse(&self.repository_url).ok_or_else(|| {
            RepositoryExplorationError::InvalidReceipt("invalid target repository root".into())
        })?;
        if !explicit_repositories(question).contains(&repository) {
            return Err(RepositoryExplorationError::InvalidReceipt(
                "target repository is absent from the bound question".into(),
            ));
        }
        if let Some(commit_snapshot) = self.api_snapshots.first() {
            verify_api_snapshot(store, commit_snapshot)?;
            verify_snapshot_url(commit_snapshot, &repository.head_commit_api_url()?)?;
        }
        if let Some(tree_snapshot) = self.api_snapshots.get(1) {
            let commit = read_commit(store, &self.api_snapshots[0])?;
            let canonical_repository = commit.canonical_repository()?;
            verify_commit_repository_binding(
                &repository,
                &canonical_repository,
                &self.api_snapshots[0],
            )?;
            verify_api_snapshot(store, tree_snapshot)?;
            verify_snapshot_url(
                tree_snapshot,
                &canonical_repository.tree_api_url(&commit.sha)?,
            )?;
        }
        if self
            .failure_detail
            .as_ref()
            .is_some_and(|detail| detail.is_empty() || detail.len() > MAX_FAILURE_DETAIL_BYTES)
        {
            return Err(RepositoryExplorationError::InvalidReceipt(
                "malformed target failure detail".into(),
            ));
        }
        self.verify_outcome(store, question, &repository)?;
        if self.integrity_sha256 != self.rebuild_integrity()? {
            return Err(RepositoryExplorationError::InvalidReceipt(
                "target integrity digest changed".into(),
            ));
        }
        Ok(())
    }

    fn verify_outcome(
        &self,
        store: &EvidenceStore,
        question: &str,
        repository: &GitHubRepository,
    ) -> Result<(), RepositoryExplorationError> {
        match self.outcome {
            RepositoryTargetOutcome::CandidateDiscovered => {
                if self.api_snapshots.len() != 2
                    || self.failure_detail.is_some()
                    || self.selected_path.is_none()
                    || self.candidate.is_none()
                {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "successful target resolution has incomplete evidence".into(),
                    ));
                }
                let commit = read_commit(store, &self.api_snapshots[0])?;
                let canonical_repository = commit.canonical_repository()?;
                verify_commit_repository_binding(
                    repository,
                    &canonical_repository,
                    &self.api_snapshots[0],
                )?;
                let tree = read_tree(store, &self.api_snapshots[1])?;
                verify_tree_observation(self, &tree)?;
                let selected = select_tree_file(&tree.tree, question).ok_or_else(|| {
                    RepositoryExplorationError::InvalidReceipt(
                        "selected target file cannot be rebuilt".into(),
                    )
                })?;
                if Some(&selected.path) != self.selected_path.as_ref() {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "selected target path changed".into(),
                    ));
                }
                let expected = canonical_repository.candidate_from_tree(selected, &commit.sha)?;
                if Some(&expected) != self.candidate.as_ref() {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "target candidate changed".into(),
                    ));
                }
            }
            RepositoryTargetOutcome::NoMatchingFile => {
                if self.api_snapshots.len() != 2
                    || self.failure_detail.is_some()
                    || self.selected_path.is_some()
                    || self.candidate.is_some()
                {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "no-match target resolution has inconsistent evidence".into(),
                    ));
                }
                let tree = read_tree(store, &self.api_snapshots[1])?;
                verify_tree_observation(self, &tree)?;
                if tree.truncated {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "a truncated tree cannot prove that a named file is absent".into(),
                    ));
                }
                if select_tree_file(&tree.tree, question).is_some() {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "no-match target outcome is not rebuildable".into(),
                    ));
                }
            }
            RepositoryTargetOutcome::Failed => {
                if self.failure_detail.is_none()
                    || self.selected_path.is_some()
                    || self.candidate.is_some()
                {
                    return Err(RepositoryExplorationError::InvalidReceipt(
                        "failed target resolution lacks a typed failure".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn rebuild_integrity(&self) -> Result<Sha256Digest, RepositoryExplorationError> {
        let payload = RepositoryTargetPayload {
            algorithm_revision: &self.algorithm_revision,
            outcome: self.outcome,
            repository_url: &self.repository_url,
            request_question_sha256: self.request_question_sha256,
            maximum_api_requests: self.maximum_api_requests,
            maximum_tree_entries: self.maximum_tree_entries,
            observed_tree_entries: self.observed_tree_entries,
            tree_truncated: self.tree_truncated,
            selected_path: &self.selected_path,
            api_snapshots: &self.api_snapshots,
            candidate: &self.candidate,
            failure_detail: &self.failure_detail,
        };
        serde_json::to_vec(&payload)
            .map(|bytes| Sha256Digest::hash(&bytes))
            .map_err(RepositoryExplorationError::Serialize)
    }
}

pub(crate) fn resolve_repository_targets<R, T>(
    store: &EvidenceStore,
    reader: &BoundedHttpReader<R, T>,
    question: &str,
    now_unix_ms: u64,
) -> Result<Vec<RepositoryTargetReceipt>, RepositoryExplorationError>
where
    R: AddressResolver,
    T: HttpTransport,
{
    if explicit_file_hints(question).is_empty() {
        return Ok(Vec::new());
    }
    explicit_repositories(question)
        .into_iter()
        .take(MAX_TARGET_REPOSITORIES)
        .map(|repository| {
            resolve_repository_target(store, reader, &repository, question, now_unix_ms)
        })
        .collect()
}

pub(crate) fn is_repository_target_candidate(candidate: &SearchCandidate) -> bool {
    candidate.provider == TARGET_PROVIDER
}

fn resolve_repository_target<R, T>(
    store: &EvidenceStore,
    reader: &BoundedHttpReader<R, T>,
    repository: &GitHubRepository,
    question: &str,
    now_unix_ms: u64,
) -> Result<RepositoryTargetReceipt, RepositoryExplorationError>
where
    R: AddressResolver,
    T: HttpTransport,
{
    let mut receipt = RepositoryTargetReceipt {
        algorithm_revision: TARGET_ALGORITHM_REVISION.into(),
        outcome: RepositoryTargetOutcome::Failed,
        repository_url: repository.root_url()?,
        request_question_sha256: Sha256Digest::hash(question.as_bytes()),
        maximum_api_requests: 2,
        maximum_tree_entries: u32::try_from(MAX_TREE_ENTRIES).unwrap_or(u32::MAX),
        observed_tree_entries: 0,
        tree_truncated: false,
        selected_path: None,
        api_snapshots: Vec::new(),
        candidate: None,
        failure_detail: None,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    let commit_url = repository.head_commit_api_url()?;
    let commit_snapshot = match fetch_api_snapshot(store, reader, &commit_url, now_unix_ms) {
        Ok(snapshot) => snapshot,
        Err(error) => return finalize_target_failure(store, question, receipt, error.to_string()),
    };
    receipt.api_snapshots.push(commit_snapshot);
    let commit = match read_commit(store, &receipt.api_snapshots[0]) {
        Ok(commit) => commit,
        Err(error) => return finalize_target_failure(store, question, receipt, error.to_string()),
    };
    let canonical_repository = match commit.canonical_repository() {
        Ok(repository) => repository,
        Err(error) => return finalize_target_failure(store, question, receipt, error.to_string()),
    };
    if let Err(error) = verify_commit_repository_binding(
        repository,
        &canonical_repository,
        &receipt.api_snapshots[0],
    ) {
        return finalize_target_failure(store, question, receipt, error.to_string());
    }
    let tree_url = canonical_repository.tree_api_url(&commit.sha)?;
    let tree_snapshot = match fetch_api_snapshot(store, reader, &tree_url, now_unix_ms) {
        Ok(snapshot) => snapshot,
        Err(error) => return finalize_target_failure(store, question, receipt, error.to_string()),
    };
    receipt.api_snapshots.push(tree_snapshot);
    let tree = match read_tree(store, &receipt.api_snapshots[1]) {
        Ok(tree) => tree,
        Err(error) => return finalize_target_failure(store, question, receipt, error.to_string()),
    };
    receipt.observed_tree_entries =
        u32::try_from(tree.tree.len().min(MAX_TREE_ENTRIES)).unwrap_or(u32::MAX);
    receipt.tree_truncated = tree.truncated || tree.tree.len() > MAX_TREE_ENTRIES;
    let Some(selected) = select_tree_file(&tree.tree, question) else {
        if receipt.tree_truncated {
            return finalize_target_failure(
                store,
                question,
                receipt,
                "GitHub returned a truncated tree before the named file could be resolved".into(),
            );
        }
        receipt.outcome = RepositoryTargetOutcome::NoMatchingFile;
        return finalize_target(store, question, receipt);
    };
    receipt.selected_path = Some(selected.path.clone());
    receipt.candidate = Some(canonical_repository.candidate_from_tree(selected, &commit.sha)?);
    receipt.outcome = RepositoryTargetOutcome::CandidateDiscovered;
    finalize_target(store, question, receipt)
}

fn finalize_target_failure(
    store: &EvidenceStore,
    question: &str,
    mut receipt: RepositoryTargetReceipt,
    detail: String,
) -> Result<RepositoryTargetReceipt, RepositoryExplorationError> {
    receipt.outcome = RepositoryTargetOutcome::Failed;
    receipt.selected_path = None;
    receipt.candidate = None;
    receipt.failure_detail = Some(bounded_detail(detail));
    finalize_target(store, question, receipt)
}

fn finalize_target(
    store: &EvidenceStore,
    question: &str,
    mut receipt: RepositoryTargetReceipt,
) -> Result<RepositoryTargetReceipt, RepositoryExplorationError> {
    receipt.integrity_sha256 = receipt.rebuild_integrity()?;
    receipt.verify_integrity(store, question)?;
    Ok(receipt)
}

pub(crate) fn explore_repository<R, T>(
    store: &EvidenceStore,
    reader: &BoundedHttpReader<R, T>,
    repository_url: &str,
    repository_source_sha256: Sha256Digest,
    question: &str,
    now_unix_ms: u64,
) -> Result<Option<RepositoryExplorationReceipt>, RepositoryExplorationError>
where
    R: AddressResolver,
    T: HttpTransport,
{
    let Some(repository) = GitHubRepository::parse(repository_url) else {
        return Ok(None);
    };
    let mut receipt = RepositoryExplorationReceipt {
        algorithm_revision: ALGORITHM_REVISION.into(),
        outcome: RepositoryExplorationOutcome::Failed,
        repository_url: repository_url.into(),
        repository_source_sha256,
        request_question_sha256: Sha256Digest::hash(question.as_bytes()),
        maximum_api_requests: MAX_API_REQUESTS,
        maximum_root_entries: u16::try_from(MAX_ROOT_ENTRIES).unwrap_or(u16::MAX),
        observed_root_entries: 0,
        root_entries_truncated: false,
        selected_directory: None,
        api_snapshots: Vec::new(),
        candidate: None,
        failure_detail: None,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };

    let root_url = repository.root_api_url()?;
    let root_snapshot = match fetch_api_snapshot(store, reader, &root_url, now_unix_ms) {
        Ok(snapshot) => snapshot,
        Err(error) => return finalize_failure(store, question, receipt, error.to_string()),
    };
    receipt.api_snapshots.push(root_snapshot);
    let entries = match read_root_entries(store, &receipt.api_snapshots[0]) {
        Ok(entries) => entries,
        Err(error) => return finalize_failure(store, question, receipt, error.to_string()),
    };
    receipt.observed_root_entries =
        u16::try_from(entries.len().min(MAX_ROOT_ENTRIES)).unwrap_or(u16::MAX);
    receipt.root_entries_truncated = entries.len() > MAX_ROOT_ENTRIES;
    let Some(selected) = select_directory(&entries, question) else {
        receipt.outcome = RepositoryExplorationOutcome::NoRelevantDirectory;
        return finalize(store, question, receipt).map(Some);
    };
    receipt.selected_directory = Some(selected.path.clone());

    let readme_url = repository.directory_readme_api_url(&selected.path)?;
    let readme_snapshot = match fetch_api_snapshot(store, reader, &readme_url, now_unix_ms) {
        Ok(snapshot) => snapshot,
        Err(error) => return finalize_failure(store, question, receipt, error.to_string()),
    };
    receipt.api_snapshots.push(readme_snapshot);
    let metadata = match read_metadata(store, &receipt.api_snapshots[1]) {
        Ok(metadata) => metadata,
        Err(error) => return finalize_failure(store, question, receipt, error.to_string()),
    };
    let candidate = match repository.candidate_from_metadata(&selected.path, &metadata) {
        Ok(candidate) => candidate,
        Err(error) => return finalize_failure(store, question, receipt, error.to_string()),
    };
    receipt.outcome = RepositoryExplorationOutcome::CandidateDiscovered;
    receipt.candidate = Some(candidate);
    finalize(store, question, receipt).map(Some)
}

fn finalize_failure(
    store: &EvidenceStore,
    question: &str,
    mut receipt: RepositoryExplorationReceipt,
    detail: String,
) -> Result<Option<RepositoryExplorationReceipt>, RepositoryExplorationError> {
    receipt.outcome = RepositoryExplorationOutcome::Failed;
    receipt.candidate = None;
    receipt.failure_detail = Some(bounded_detail(detail));
    finalize(store, question, receipt).map(Some)
}

fn finalize(
    store: &EvidenceStore,
    question: &str,
    mut receipt: RepositoryExplorationReceipt,
) -> Result<RepositoryExplorationReceipt, RepositoryExplorationError> {
    receipt.integrity_sha256 = receipt.rebuild_integrity()?;
    receipt.verify_integrity(store, question)?;
    Ok(receipt)
}

fn fetch_api_snapshot<R, T>(
    store: &EvidenceStore,
    reader: &BoundedHttpReader<R, T>,
    url: &str,
    now_unix_ms: u64,
) -> Result<SourceSnapshot, RepositoryExplorationError>
where
    R: AddressResolver,
    T: HttpTransport,
{
    let response = reader
        .fetch(url)
        .map_err(|error| RepositoryExplorationError::Fetch(error.to_string()))?;
    if response.content_kind != ContentKind::Json {
        return Err(RepositoryExplorationError::InvalidApiResponse(
            "GitHub API response is not JSON".into(),
        ));
    }
    retain_snapshot(store, response, now_unix_ms, None, None, None)
        .map_err(|error| RepositoryExplorationError::Snapshot(error.to_string()))
}

fn read_root_entries(
    store: &EvidenceStore,
    snapshot: &SourceSnapshot,
) -> Result<Vec<GitHubContentEntry>, RepositoryExplorationError> {
    let bytes = read_snapshot(store, snapshot)?;
    serde_json::from_slice(&bytes).map_err(|error| {
        RepositoryExplorationError::InvalidApiResponse(format!("root listing: {error}"))
    })
}

fn read_metadata(
    store: &EvidenceStore,
    snapshot: &SourceSnapshot,
) -> Result<GitHubContentEntry, RepositoryExplorationError> {
    let bytes = read_snapshot(store, snapshot)?;
    serde_json::from_slice(&bytes).map_err(|error| {
        RepositoryExplorationError::InvalidApiResponse(format!("README metadata: {error}"))
    })
}

fn read_tree(
    store: &EvidenceStore,
    snapshot: &SourceSnapshot,
) -> Result<GitHubTree, RepositoryExplorationError> {
    let bytes = read_snapshot(store, snapshot)?;
    let tree: GitHubTree = serde_json::from_slice(&bytes).map_err(|error| {
        RepositoryExplorationError::InvalidApiResponse(format!("tree listing: {error}"))
    })?;
    if !valid_git_object_id(&tree.sha) {
        return Err(RepositoryExplorationError::InvalidApiResponse(
            "tree listing has an invalid commit identity".into(),
        ));
    }
    if tree.tree.len() > MAX_TREE_ENTRIES {
        return Err(RepositoryExplorationError::InvalidApiResponse(
            "tree listing exceeds the fixed entry bound".into(),
        ));
    }
    Ok(tree)
}

fn read_commit(
    store: &EvidenceStore,
    snapshot: &SourceSnapshot,
) -> Result<GitHubCommit, RepositoryExplorationError> {
    let bytes = read_snapshot(store, snapshot)?;
    let commit: GitHubCommit = serde_json::from_slice(&bytes).map_err(|error| {
        RepositoryExplorationError::InvalidApiResponse(format!("commit response: {error}"))
    })?;
    if !valid_git_object_id(&commit.sha) {
        return Err(RepositoryExplorationError::InvalidApiResponse(
            "commit response has an invalid identity".into(),
        ));
    }
    Ok(commit)
}

fn read_snapshot(
    store: &EvidenceStore,
    snapshot: &SourceSnapshot,
) -> Result<Vec<u8>, RepositoryExplorationError> {
    store
        .read_verified(
            snapshot.snapshot_sha256,
            snapshot.snapshot_bytes,
            MAX_API_SNAPSHOT_BYTES,
        )
        .map_err(RepositoryExplorationError::Evidence)
}

fn verify_api_snapshot(
    store: &EvidenceStore,
    snapshot: &SourceSnapshot,
) -> Result<(), RepositoryExplorationError> {
    if snapshot.content_kind != ContentKind::Json
        || snapshot.snapshot_bytes == 0
        || snapshot.snapshot_bytes > MAX_API_SNAPSHOT_BYTES
        || snapshot.invalidated
    {
        return Err(RepositoryExplorationError::InvalidReceipt(
            "invalid API snapshot metadata".into(),
        ));
    }
    read_snapshot(store, snapshot).map(|_| ())
}

fn verify_snapshot_url(
    snapshot: &SourceSnapshot,
    expected: &str,
) -> Result<(), RepositoryExplorationError> {
    if snapshot.original_url == expected
        && snapshot.final_url == expected
        && snapshot.redirects.is_empty()
    {
        return Ok(());
    }
    let safe_repository_alias_redirect = snapshot.original_url == expected
        && snapshot.redirects.as_slice().first().is_some_and(|hop| {
            snapshot.redirects.len() == 1
                && matches!(hop.status, 301 | 308)
                && hop.from_url == expected
                && hop.to_url == snapshot.final_url
                && github_repository_alias_redirect_id(expected, &snapshot.final_url).is_some()
        });
    if !safe_repository_alias_redirect {
        return Err(RepositoryExplorationError::InvalidReceipt(
            "API snapshot URL or redirect chain changed".into(),
        ));
    }
    Ok(())
}

fn verify_commit_repository_binding(
    requested: &GitHubRepository,
    canonical: &GitHubRepository,
    commit_snapshot: &SourceSnapshot,
) -> Result<(), RepositoryExplorationError> {
    if requested == canonical {
        return Ok(());
    }
    let expected = requested.head_commit_api_url()?;
    if commit_snapshot.original_url != expected
        || commit_snapshot.redirects.len() != 1
        || github_repository_alias_redirect_id(&expected, &commit_snapshot.final_url).is_none()
    {
        return Err(RepositoryExplorationError::InvalidReceipt(
            "canonical commit repository differs without a bound GitHub alias redirect".into(),
        ));
    }
    Ok(())
}

/// GitHub returns one permanent same-origin redirect when a repository has
/// moved or an owner alias is used. The canonical API form replaces only
/// `/repos/{owner}/{name}` with `/repositories/{numeric_id}` and preserves the
/// requested operation and query. Accepting that exact shape keeps receipts
/// usable for renamed repositories without granting a redirect to another
/// origin or another API operation.
fn github_repository_alias_redirect_id(expected: &str, final_url: &str) -> Option<String> {
    let (Ok(expected), Ok(final_url)) = (Url::parse(expected), Url::parse(final_url)) else {
        return None;
    };
    let safe_origin = |url: &Url| {
        url.scheme() == "https"
            && url.host_str() == Some("api.github.com")
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    };
    if !safe_origin(&expected) || !safe_origin(&final_url) || expected.query() != final_url.query()
    {
        return None;
    }
    let expected_segments = expected.path_segments()?.collect::<Vec<_>>();
    let final_segments = final_url.path_segments()?.collect::<Vec<_>>();
    let valid = expected_segments.len() >= 4
        && final_segments.len() >= 3
        && expected_segments[0] == "repos"
        && !expected_segments[1].is_empty()
        && !expected_segments[2].is_empty()
        && final_segments[0] == "repositories"
        && !final_segments[1].is_empty()
        && final_segments[1].bytes().all(|byte| byte.is_ascii_digit())
        && final_segments[1].bytes().any(|byte| byte != b'0')
        && expected_segments[3..] == final_segments[2..];
    valid.then(|| final_segments[1].to_owned())
}

fn verify_root_observation(
    receipt: &RepositoryExplorationReceipt,
    entries: &[GitHubContentEntry],
) -> Result<(), RepositoryExplorationError> {
    let observed = u16::try_from(entries.len().min(MAX_ROOT_ENTRIES)).unwrap_or(u16::MAX);
    if receipt.observed_root_entries != observed
        || receipt.root_entries_truncated != (entries.len() > MAX_ROOT_ENTRIES)
    {
        return Err(RepositoryExplorationError::InvalidReceipt(
            "root-entry observation changed".into(),
        ));
    }
    Ok(())
}

fn verify_tree_observation(
    receipt: &RepositoryTargetReceipt,
    tree: &GitHubTree,
) -> Result<(), RepositoryExplorationError> {
    let observed = u32::try_from(tree.tree.len().min(MAX_TREE_ENTRIES)).unwrap_or(u32::MAX);
    if receipt.observed_tree_entries != observed
        || receipt.tree_truncated != (tree.truncated || tree.tree.len() > MAX_TREE_ENTRIES)
    {
        return Err(RepositoryExplorationError::InvalidReceipt(
            "tree-entry observation changed".into(),
        ));
    }
    Ok(())
}

fn select_directory<'a>(
    entries: &'a [GitHubContentEntry],
    question: &str,
) -> Option<&'a GitHubContentEntry> {
    let question_tokens = lexical_tokens(question);
    entries
        .iter()
        .take(MAX_ROOT_ENTRIES)
        .filter(|entry| {
            entry.kind == "dir"
                && entry.path == entry.name
                && valid_relative_path(&entry.path)
                && lexical_score(&entry.name, &question_tokens) > 0
        })
        .max_by_key(|entry| {
            (
                lexical_score(&entry.name, &question_tokens),
                Reverse(entry.path.to_ascii_lowercase()),
            )
        })
}

fn lexical_score(name: &str, question_tokens: &[String]) -> usize {
    let normalized = name.to_ascii_lowercase();
    let name_tokens = lexical_tokens(name);
    let exact = usize::from(question_tokens.iter().any(|token| token == &normalized));
    exact.saturating_mul(100).saturating_add(
        name_tokens
            .iter()
            .filter(|token| question_tokens.contains(token))
            .count(),
    )
}

fn lexical_tokens(value: &str) -> Vec<String> {
    value
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn explicit_repositories(question: &str) -> Vec<GitHubRepository> {
    let mut repositories = BTreeSet::new();
    for raw in question.split_whitespace() {
        let mut token = raw.trim_matches(|character: char| {
            matches!(
                character,
                '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':'
            )
        });
        token = token.trim_end_matches(['.', '?', '!']);
        token = token
            .strip_suffix("'s")
            .or_else(|| token.strip_suffix("’s"))
            .unwrap_or(token);
        if let Some(repository) = GitHubRepository::parse_question_token(token) {
            repositories.insert(repository);
        }
    }
    repositories.into_iter().collect()
}

fn select_tree_file<'a>(
    entries: &'a [GitHubTreeEntry],
    question: &str,
) -> Option<&'a GitHubTreeEntry> {
    let file_hints = explicit_file_hints(question);
    if file_hints.is_empty() {
        return None;
    }
    let question_tokens = lexical_tokens(question);
    let asks_for_test = question_tokens
        .iter()
        .any(|token| matches!(token.as_str(), "test" | "tests" | "testing"));
    entries
        .iter()
        .filter(|entry| {
            entry.kind == "blob"
                && entry.size > 0
                && valid_relative_path(&entry.path)
                && tree_path_score(entry, &file_hints, &question_tokens, asks_for_test) > 0
        })
        .max_by_key(|entry| {
            let lower = entry.path.to_ascii_lowercase();
            (
                tree_path_score(entry, &file_hints, &question_tokens, asks_for_test),
                Reverse(lower.matches('/').count()),
                Reverse(lower),
            )
        })
}

fn tree_path_score(
    entry: &GitHubTreeEntry,
    file_hints: &BTreeSet<String>,
    question_tokens: &[String],
    asks_for_test: bool,
) -> usize {
    let path = entry.path.to_ascii_lowercase();
    let basename = path.rsplit('/').next().unwrap_or(path.as_str());
    let stem = basename.split('.').next().unwrap_or(basename);
    let exact_path = usize::from(file_hints.contains(&path)).saturating_mul(10_000);
    let exact_basename = usize::from(file_hints.contains(basename)).saturating_mul(1_000);
    if exact_path == 0 && exact_basename == 0 {
        return 0;
    }
    let exact_stem =
        usize::from(stem.len() >= 3 && question_tokens.iter().any(|token| token == stem))
            .saturating_mul(100);
    let overlap = lexical_tokens(&path)
        .iter()
        .filter(|token| token.len() >= 3 && question_tokens.contains(token))
        .count();
    let mut score = exact_path
        .saturating_add(exact_basename)
        .saturating_add(exact_stem)
        .saturating_add(overlap);
    if !asks_for_test
        && path
            .split('/')
            .any(|segment| matches!(segment, "test" | "tests" | "testing"))
    {
        score /= 4;
    }
    score
}

fn explicit_file_hints(question: &str) -> BTreeSet<String> {
    let mut hints = BTreeSet::new();
    for raw in question.split_whitespace() {
        let mut token = raw.trim_matches(|character: char| {
            matches!(
                character,
                '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':'
            )
        });
        token = token.trim_end_matches(['.', '?', '!']);
        token = token
            .strip_suffix("'s")
            .or_else(|| token.strip_suffix("’s"))
            .unwrap_or(token);
        let token = token.to_ascii_lowercase();
        let basename = token.rsplit('/').next().unwrap_or(token.as_str());
        if looks_like_file(basename) || is_well_known_file(basename) {
            hints.insert(basename.into());
            if !token.contains("://") && valid_relative_path(&token) {
                hints.insert(token);
            }
        }
    }
    hints
}

impl GitHubRepository {
    fn parse(value: &str) -> Option<Self> {
        let url = Url::parse(value).ok()?;
        if url.scheme() != "https"
            || url.host_str()? != "github.com"
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        let mut segments = url.path_segments()?.collect::<Vec<_>>();
        if segments.last() == Some(&"") {
            segments.pop();
        }
        if segments.len() != 2
            || !valid_owner(segments[0])
            || !valid_repo(segments[1])
            || segments[1].to_ascii_lowercase().ends_with(".git")
        {
            return None;
        }
        Some(Self {
            owner: segments[0].into(),
            name: segments[1].into(),
        })
    }

    fn parse_question_token(value: &str) -> Option<Self> {
        if value.starts_with("https://") {
            let url = Url::parse(value).ok()?;
            if url.scheme() != "https" || url.host_str()? != "github.com" {
                return None;
            }
            let segments = url
                .path_segments()?
                .filter(|segment| !segment.is_empty())
                .collect::<Vec<_>>();
            return Self::from_parts(segments.first()?, segments.get(1)?);
        }
        let mut segments = value.split('/');
        let owner = segments.next()?;
        let name = segments.next()?;
        if segments.next().is_some() || looks_like_file(name) {
            return None;
        }
        Self::from_parts(owner, name)
    }

    fn from_parts(owner: &str, name: &str) -> Option<Self> {
        let name = name.strip_suffix(".git").unwrap_or(name);
        if !valid_owner(owner) || !valid_repo(name) {
            return None;
        }
        Some(Self {
            owner: owner.into(),
            name: name.into(),
        })
    }

    fn root_url(&self) -> Result<String, RepositoryExplorationError> {
        let mut url = Url::parse("https://github.com/").map_err(|error| {
            RepositoryExplorationError::InvalidApiResponse(format!(
                "GitHub repository base URL: {error}"
            ))
        })?;
        url.path_segments_mut()
            .map_err(|()| {
                RepositoryExplorationError::InvalidApiResponse(
                    "GitHub repository URL is opaque".into(),
                )
            })?
            .extend([self.owner.as_str(), self.name.as_str()]);
        Ok(url.into())
    }

    fn head_commit_api_url(&self) -> Result<String, RepositoryExplorationError> {
        api_url(["repos", &self.owner, &self.name, "commits", "HEAD"])
    }

    fn tree_api_url(&self, commit_sha: &str) -> Result<String, RepositoryExplorationError> {
        if !valid_git_object_id(commit_sha) {
            return Err(RepositoryExplorationError::InvalidApiResponse(
                "invalid commit identity for GitHub tree request".into(),
            ));
        }
        let mut url = Url::parse(&api_url([
            "repos",
            &self.owner,
            &self.name,
            "git",
            "trees",
            commit_sha,
        ])?)
        .map_err(|error| {
            RepositoryExplorationError::InvalidApiResponse(format!("GitHub tree URL: {error}"))
        })?;
        url.query_pairs_mut().append_pair("recursive", "1");
        Ok(url.into())
    }

    fn candidate_from_tree(
        &self,
        entry: &GitHubTreeEntry,
        commit_sha: &str,
    ) -> Result<SearchCandidate, RepositoryExplorationError> {
        if entry.kind != "blob"
            || entry.size == 0
            || !valid_relative_path(&entry.path)
            || !valid_git_object_id(commit_sha)
        {
            return Err(RepositoryExplorationError::InvalidApiResponse(
                "malformed selected tree file".into(),
            ));
        }
        let mut url = Url::parse("https://raw.githubusercontent.com/").map_err(|error| {
            RepositoryExplorationError::InvalidApiResponse(format!("raw GitHub base URL: {error}"))
        })?;
        url.path_segments_mut()
            .map_err(|()| {
                RepositoryExplorationError::InvalidApiResponse("raw GitHub URL is opaque".into())
            })?
            .extend([self.owner.as_str(), self.name.as_str(), commit_sha])
            .extend(entry.path.split('/'));
        let candidate = SearchCandidate {
            url: url.into(),
            title: format!(
                "Official GitHub source: {}/{} {}",
                self.owner, self.name, entry.path
            ),
            snippet: format!(
                "Question-targeted primary source file from {}/{}.",
                self.owner, self.name
            ),
            published_date: None,
            provider: TARGET_PROVIDER.into(),
            source_quality: SourceQuality::OfficialPrimary,
        };
        candidate.validate().map_err(|error| {
            RepositoryExplorationError::InvalidApiResponse(format!(
                "invalid target candidate: {error}"
            ))
        })?;
        Ok(candidate)
    }

    fn root_api_url(&self) -> Result<String, RepositoryExplorationError> {
        api_url(["repos", &self.owner, &self.name, "contents"])
    }

    fn directory_readme_api_url(
        &self,
        directory: &str,
    ) -> Result<String, RepositoryExplorationError> {
        if !valid_relative_path(directory) {
            return Err(RepositoryExplorationError::InvalidApiResponse(
                "unsafe repository directory path".into(),
            ));
        }
        api_url(["repos", &self.owner, &self.name, "readme", directory])
    }

    fn candidate_from_metadata(
        &self,
        directory: &str,
        metadata: &GitHubContentEntry,
    ) -> Result<SearchCandidate, RepositoryExplorationError> {
        let expected_prefix = format!("{directory}/");
        if metadata.kind != "file"
            || !metadata.name.to_ascii_lowercase().starts_with("readme")
            || !valid_relative_path(&metadata.path)
            || !metadata.path.starts_with(&expected_prefix)
            || metadata.path.rsplit('/').next() != Some(metadata.name.as_str())
            || metadata.sha.len() != 40
            || !metadata.sha.bytes().all(|byte| byte.is_ascii_hexdigit())
            || metadata.size == 0
            || metadata.size > MAX_API_SNAPSHOT_BYTES
        {
            return Err(RepositoryExplorationError::InvalidApiResponse(
                "malformed directory README metadata".into(),
            ));
        }
        let download_url = metadata.download_url.as_deref().ok_or_else(|| {
            RepositoryExplorationError::InvalidApiResponse("missing README download URL".into())
        })?;
        self.validate_download_url(download_url, &metadata.path)?;
        let candidate = SearchCandidate {
            url: download_url.into(),
            title: format!("Official GitHub README: {}", metadata.path),
            snippet: String::new(),
            published_date: None,
            provider: "github-rest-contents-v1".into(),
            source_quality: SourceQuality::OfficialPrimary,
        };
        candidate.validate().map_err(|error| {
            RepositoryExplorationError::InvalidApiResponse(format!(
                "invalid discovered candidate: {error}"
            ))
        })?;
        Ok(candidate)
    }

    fn validate_download_url(
        &self,
        value: &str,
        metadata_path: &str,
    ) -> Result<(), RepositoryExplorationError> {
        let url = Url::parse(value).map_err(|error| {
            RepositoryExplorationError::InvalidApiResponse(format!(
                "invalid README download URL: {error}"
            ))
        })?;
        if url.scheme() != "https"
            || url.host_str() != Some("raw.githubusercontent.com")
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(RepositoryExplorationError::InvalidApiResponse(
                "README download URL is outside the fixed raw GitHub origin".into(),
            ));
        }
        let segments = url.path_segments().ok_or_else(|| {
            RepositoryExplorationError::InvalidApiResponse("missing download path".into())
        })?;
        let segments = segments.collect::<Vec<_>>();
        let expected_path = metadata_path.split('/').collect::<Vec<_>>();
        if segments.len() <= expected_path.len().saturating_add(2)
            || !segments[0].eq_ignore_ascii_case(&self.owner)
            || !segments[1].eq_ignore_ascii_case(&self.name)
            || segments[segments.len() - expected_path.len()..] != expected_path
        {
            return Err(RepositoryExplorationError::InvalidApiResponse(
                "README download URL does not match repository metadata".into(),
            ));
        }
        Ok(())
    }
}

fn looks_like_file(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        ".py", ".rs", ".js", ".ts", ".md", ".json", ".yaml", ".yml", ".toml", ".txt", ".go",
        ".java", ".c", ".h", ".cpp", ".hpp",
    ]
    .iter()
    .any(|extension| lower.ends_with(extension))
}

fn is_well_known_file(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "readme" | "license" | "copying" | "changelog" | "security" | "makefile" | "dockerfile"
    )
}

fn valid_git_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn api_url<const N: usize>(segments: [&str; N]) -> Result<String, RepositoryExplorationError> {
    let mut url = Url::parse("https://api.github.com/").map_err(|error| {
        RepositoryExplorationError::InvalidApiResponse(format!("GitHub API base URL: {error}"))
    })?;
    url.path_segments_mut()
        .map_err(|()| {
            RepositoryExplorationError::InvalidApiResponse("GitHub API URL is opaque".into())
        })?
        .extend(segments);
    Ok(url.into())
}

fn valid_owner(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 39
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn valid_repo(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_relative_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
}

fn bounded_detail(mut detail: String) -> String {
    if detail.is_empty() {
        return "repository exploration failed without detail".into();
    }
    if detail.len() > MAX_FAILURE_DETAIL_BYTES {
        let mut end = MAX_FAILURE_DETAIL_BYTES;
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        detail.truncate(end);
    }
    detail
}

#[derive(Debug, Error)]
pub enum RepositoryExplorationError {
    #[error("repository exploration fetch failed: {0}")]
    Fetch(String),
    #[error("repository exploration snapshot failed: {0}")]
    Snapshot(String),
    #[error("invalid GitHub API response: {0}")]
    InvalidApiResponse(String),
    #[error("invalid repository exploration receipt: {0}")]
    InvalidReceipt(String),
    #[error("repository exploration evidence failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("repository exploration receipt serialization failed: {0}")]
    Serialize(serde_json::Error),
}

#[cfg(test)]
mod target_tests {
    use super::*;

    fn entry(path: &str) -> GitHubTreeEntry {
        GitHubTreeEntry {
            path: path.into(),
            kind: "blob".into(),
            size: 1,
        }
    }

    #[test]
    fn exact_target_requires_an_explicit_filename_and_prefers_source_over_tests() {
        let entries = vec![
            entry("tests/unit/test_utils_unpacking.py"),
            entry("src/pip/_internal/utils/unpacking.py"),
        ];
        assert!(select_tree_file(&entries, "Review pypa/pip extraction safety").is_none());
        assert_eq!(
            select_tree_file(&entries, "Review pypa/pip's unpacking.py extraction safety")
                .map(|selected| selected.path.as_str()),
            Some("src/pip/_internal/utils/unpacking.py")
        );
    }

    #[test]
    fn raw_candidate_is_bound_to_the_observed_tree_commit() {
        let repository = GitHubRepository::from_parts("pypa", "pip").expect("repository");
        let candidate = repository
            .candidate_from_tree(
                &entry("src/pip/_internal/utils/unpacking.py"),
                "2222222222222222222222222222222222222222",
            )
            .expect("candidate");
        assert_eq!(
            candidate.url,
            "https://raw.githubusercontent.com/pypa/pip/2222222222222222222222222222222222222222/src/pip/_internal/utils/unpacking.py"
        );
        assert!(
            repository
                .candidate_from_tree(&entry("README.md"), "HEAD")
                .is_err()
        );
    }

    fn redirected_snapshot(expected: &str, final_url: &str, status: u16) -> SourceSnapshot {
        SourceSnapshot {
            http_status: None,
            source_id: "source:sha256:fixture".into(),
            original_url: expected.into(),
            final_url: final_url.into(),
            redirects: vec![crate::snapshot::RedirectHop {
                status,
                from_url: expected.into(),
                to_url: final_url.into(),
            }],
            content_kind: ContentKind::Json,
            media_type: "application/json".into(),
            snapshot_sha256: Sha256Digest::hash(b"fixture"),
            snapshot_bytes: 7,
            retrieved_at_unix_ms: 1,
            published_date: None,
            applicable_date: None,
            valid_until_unix_ms: None,
            invalidated: false,
        }
    }

    #[test]
    fn github_repository_alias_redirect_preserves_the_bound_api_operation() {
        let expected = "https://api.github.com/repos/npm/node-tar/commits/HEAD";
        let canonical = "https://api.github.com/repositories/1534331/commits/HEAD";
        assert_eq!(
            github_repository_alias_redirect_id(expected, canonical).as_deref(),
            Some("1534331")
        );
        verify_snapshot_url(&redirected_snapshot(expected, canonical, 301), expected)
            .expect("same-origin permanent repository alias");

        let tree_expected = "https://api.github.com/repos/npm/node-tar/git/trees/2222222222222222222222222222222222222222?recursive=1";
        let tree_canonical = "https://api.github.com/repositories/1534331/git/trees/2222222222222222222222222222222222222222?recursive=1";
        verify_snapshot_url(
            &redirected_snapshot(tree_expected, tree_canonical, 301),
            tree_expected,
        )
        .expect("same-origin tree operation alias");
    }

    #[test]
    fn github_repository_alias_redirect_rejects_origin_operation_and_query_changes() {
        let expected = "https://api.github.com/repos/npm/node-tar/commits/HEAD";
        for final_url in [
            "https://example.com/repositories/1534331/commits/HEAD",
            "https://api.github.com/repositories/1534331/git/trees/HEAD",
            "https://api.github.com/repositories/1534331/commits/HEAD?other=1",
        ] {
            assert!(
                verify_snapshot_url(&redirected_snapshot(expected, final_url, 301), expected)
                    .is_err()
            );
        }
        assert!(
            verify_snapshot_url(
                &redirected_snapshot(
                    expected,
                    "https://api.github.com/repositories/1534331/commits/HEAD",
                    302,
                ),
                expected,
            )
            .is_err()
        );
    }

    #[test]
    fn canonical_commit_repository_is_bound_through_the_retained_alias_redirect() {
        let commit = GitHubCommit {
            sha: "2222222222222222222222222222222222222222".into(),
            html_url:
                "https://github.com/isaacs/node-tar/commit/2222222222222222222222222222222222222222"
                    .into(),
        };
        let canonical = commit.canonical_repository().expect("canonical repository");
        assert_eq!(canonical.owner, "isaacs");
        assert_eq!(canonical.name, "node-tar");

        let requested = GitHubRepository::from_parts("npm", "node-tar").expect("requested");
        let expected = requested.head_commit_api_url().expect("commit URL");
        let snapshot = redirected_snapshot(
            &expected,
            "https://api.github.com/repositories/1534331/commits/HEAD",
            301,
        );
        verify_commit_repository_binding(&requested, &canonical, &snapshot)
            .expect("retained alias binding");

        let unredirected = SourceSnapshot {
            redirects: Vec::new(),
            final_url: expected.clone(),
            ..snapshot
        };
        assert!(verify_commit_repository_binding(&requested, &canonical, &unredirected).is_err());
    }

    #[test]
    fn canonical_commit_repository_rejects_changed_commit_or_origin() {
        for html_url in [
            "https://github.com/isaacs/node-tar/commit/3333333333333333333333333333333333333333",
            "https://example.com/isaacs/node-tar/commit/2222222222222222222222222222222222222222",
        ] {
            assert!(
                GitHubCommit {
                    sha: "2222222222222222222222222222222222222222".into(),
                    html_url: html_url.into(),
                }
                .canonical_repository()
                .is_err()
            );
        }
    }
}
