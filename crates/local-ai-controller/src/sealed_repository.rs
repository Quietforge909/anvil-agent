mod complete;

use crate::{
    CodingAuditSourceFile, CodingChangeProfile, CodingCompletionVerification, CodingContextRoute,
    CodingContextRoutePolicy, CodingPreCompletionCandidate, CodingQualificationEnvironment,
    CodingRepairProblemObservation, CodingSlicedAuditSource, CodingToolConcurrency,
    CodingVerifierStatus, select_coding_context_route,
};
use local_ai_core::{Sha256Digest, ToolCallProposal, ToolDefinition};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_REPOSITORY_FILES: usize = 4_096;
const MAX_PATH_BYTES: usize = 4_096;
const MAX_FILE_BYTES_HARD: usize = 4 * 1024 * 1024;
const MAX_TOTAL_BYTES_HARD: usize = 64 * 1024 * 1024;
const MAX_VERIFICATION_HISTORY: usize = 128;
const MAX_VERIFICATION_EVIDENCE_BYTES: usize = 1024 * 1024;
const MAX_CHECKPOINT_WRITABLE_FILES: usize = 12;
const MAX_CHECKPOINT_SUMMARY_BYTES: usize = 8 * 1024;
const MAX_BATCH_EDITS: usize = 8;
const MAX_TRANSACTION_OPERATIONS: usize = 64;
const MAX_TRANSACTION_EDITS: usize = 32;
const REGULAR_FILE_MODE: u32 = 0o100_644;
const EXECUTABLE_FILE_MODE: u32 = 0o100_755;

pub const REPOSITORY_LIST_TOOL: &str = "repository_list";
pub const REPOSITORY_READ_TOOL: &str = "repository_read";
pub const REPOSITORY_EDIT_TOOL: &str = "repository_edit";
pub const REPOSITORY_EDIT_BATCH_TOOL: &str = "repository_edit_batch";
pub const REPOSITORY_REPLACE_TOOL: &str = "repository_replace";
pub const REPOSITORY_TRANSACTION_TOOL: &str = "repository_transaction";
pub const REPOSITORY_TEST_TOOL: &str = "repository_test";

/// One admitted text file in a sealed coding fixture.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRepositoryFile {
    pub path: String,
    pub content: String,
    pub writable: bool,
}

// The same repository state holds either historical fixture text or durable
// artifact references. Complete mode never carries a second, omittable inventory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
enum RepositoryContent {
    Text(String),
    Artifact { sha256: Sha256Digest, bytes: usize },
}

impl RepositoryContent {
    fn len(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
            Self::Artifact { bytes, .. } => *bytes,
        }
    }
    fn sha256(&self) -> Sha256Digest {
        match self {
            Self::Text(text) => Sha256Digest::hash(text.as_bytes()),
            Self::Artifact { sha256, .. } => *sha256,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredRepositoryFile {
    path: String,
    content: RepositoryContent,
    writable: bool,
}

impl From<SealedRepositoryFile> for StoredRepositoryFile {
    fn from(file: SealedRepositoryFile) -> Self {
        Self {
            path: file.path,
            content: RepositoryContent::Text(file.content),
            writable: file.writable,
        }
    }
}

struct CompleteRepositoryStorage {
    evidence: local_ai_store::EvidenceStore,
    limits: crate::RepositorySnapshotLimits,
    directories: BTreeMap<String, u32>,
    baseline_directories: BTreeMap<String, u32>,
}

/// Exact candidate-size limits below the controller's hard ceilings.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRepositoryLimits {
    pub max_file_bytes: usize,
    pub max_total_bytes: usize,
}

/// One exact substring replacement inside an atomic repository transaction.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRepositoryTextEdit {
    pub old: String,
    pub new: String,
}

/// One path-bound operation in an atomic connected repair. Every operation
/// names its exact active-candidate preimage; operations cannot depend on
/// another operation in the same request.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum SealedRepositoryTransactionOperation {
    Add {
        path: String,
        content: String,
        mode: u32,
    },
    Modify {
        path: String,
        expected_file_sha256: Sha256Digest,
        expected_mode: u32,
        edits: Vec<SealedRepositoryTextEdit>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_mode: Option<u32>,
    },
    Delete {
        path: String,
        expected_file_sha256: Sha256Digest,
        expected_mode: u32,
    },
    Rename {
        from_path: String,
        to_path: String,
        expected_file_sha256: Sha256Digest,
        expected_mode: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        edits: Vec<SealedRepositoryTextEdit>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_mode: Option<u32>,
    },
    ModeChange {
        path: String,
        expected_file_sha256: Sha256Digest,
        expected_mode: u32,
        new_mode: u32,
    },
}

/// Exact candidate precondition and all connected mutations for one atomic
/// commit-or-no-effect repository transition.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRepositoryTransaction {
    pub expected_candidate_sha256: Sha256Digest,
    pub operations: Vec<SealedRepositoryTransactionOperation>,
}

/// Model-facing mutation proposal. Exact candidate and preimage identities are
/// captured by the controller when it binds this proposal for execution.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRepositoryTransactionProposal {
    pub operations: Vec<SealedRepositoryTransactionProposalOperation>,
}

/// One semantic path operation proposed by a worker. This deliberately omits
/// controller-owned candidate, content, and lease identities.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum SealedRepositoryTransactionProposalOperation {
    Add {
        path: String,
        content: String,
        mode: u32,
    },
    Modify {
        path: String,
        edits: Vec<SealedRepositoryTextEdit>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_mode: Option<u32>,
    },
    Delete {
        path: String,
    },
    Rename {
        from_path: String,
        to_path: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        edits: Vec<SealedRepositoryTextEdit>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_mode: Option<u32>,
    },
    ModeChange {
        path: String,
        new_mode: u32,
    },
}

impl Default for SealedRepositoryLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 1024 * 1024,
            max_total_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Deterministic result returned by a fixture-owned candidate verifier.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateVerification {
    pub passed: bool,
    pub summary: String,
    pub evidence: Value,
}

/// Verifier boundary for one immutable view of the candidate repository.
pub trait CandidateVerifier {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Run the fixture's fixed tests against the current candidate snapshot.
    ///
    /// # Errors
    ///
    /// Returns an infrastructure error when no trustworthy test observation
    /// can be produced. Ordinary compile and test failures return
    /// [`CandidateVerification`] with `passed=false`.
    fn verify(
        &mut self,
        files: &[SealedRepositoryFile],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, Self::Error>;

    /// Verify with exact regular-file modes when the evaluator is
    /// mode-sensitive. Existing content-only evaluators retain their behavior
    /// through this conservative default.
    fn verify_with_modes(
        &mut self,
        files: &[SealedRepositoryFile],
        _modes: &BTreeMap<String, u32>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, Self::Error> {
        self.verify(files, cancelled)
    }

    /// Evaluate every file byte and explicit directory in a complete snapshot.
    /// Historical text evaluators cannot claim support by dropping entries or
    /// modes. Production evaluators override this boundary when fully wired.
    fn verify_snapshot(
        &mut self,
        snapshot: &crate::RepositorySnapshot,
        evidence: &local_ai_store::EvidenceStore,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, crate::SnapshotVerificationError<Self::Error>> {
        use crate::SnapshotVerificationError;
        if !snapshot.directories().is_empty() {
            return Err(SnapshotVerificationError::UnsupportedDirectories);
        }
        if let Some(file) = snapshot
            .files()
            .iter()
            .find(|file| file.mode != REGULAR_FILE_MODE)
        {
            return Err(SnapshotVerificationError::UnsupportedMode(
                file.path.clone(),
            ));
        }
        let files = snapshot
            .text_files(
                evidence,
                MAX_FILE_BYTES_HARD as u64,
                MAX_TOTAL_BYTES_HARD as u64,
            )
            .map_err(SnapshotVerificationError::UnsupportedContent)?;
        self.verify(&files, cancelled)
            .map_err(SnapshotVerificationError::Verifier)
    }
}

/// In-memory, path-admitted coding fixture with a replaceable verifier.
pub struct SealedRepositoryEnvironment<V> {
    complete: Option<CompleteRepositoryStorage>,
    baseline_files: BTreeMap<String, StoredRepositoryFile>,
    baseline_modes: BTreeMap<String, u32>,
    files: BTreeMap<String, StoredRepositoryFile>,
    file_modes: BTreeMap<String, u32>,
    origins: BTreeMap<String, Option<String>>,
    writable_roots: Vec<String>,
    limits: SealedRepositoryLimits,
    definitions: Vec<ToolDefinition>,
    verifier: V,
    verifier_status: CodingVerifierStatus,
    verification_history: Vec<CandidateVerification>,
    context_route_policy: Option<CodingContextRoutePolicy>,
}

impl<V> SealedRepositoryEnvironment<V> {
    /// Construct a bounded text repository and its exact tool schemas.
    ///
    /// # Errors
    ///
    /// Returns [`SealedRepositoryBuildError`] for invalid limits, paths,
    /// duplicates, empty repositories, no writable candidate, or oversized
    /// initial content.
    pub fn new(
        files: Vec<SealedRepositoryFile>,
        limits: SealedRepositoryLimits,
        verifier: V,
    ) -> Result<Self, SealedRepositoryBuildError> {
        let writable_roots = derived_writable_roots(&files);
        Self::new_with_writable_roots(files, writable_roots, limits, verifier)
    }

    /// Construct a bounded repository with explicit recursive destination
    /// scopes for add and rename operations. `.` admits every canonical
    /// relative path; ordinary paths admit themselves and descendants.
    ///
    /// # Errors
    ///
    /// Returns [`SealedRepositoryBuildError`] when a root or candidate shape
    /// is invalid, ambiguous, or outside the hard limits.
    pub fn new_with_writable_roots(
        files: Vec<SealedRepositoryFile>,
        mut writable_roots: Vec<String>,
        limits: SealedRepositoryLimits,
        verifier: V,
    ) -> Result<Self, SealedRepositoryBuildError> {
        validate_limits(limits)?;
        if files.is_empty() || files.len() > MAX_REPOSITORY_FILES {
            return Err(SealedRepositoryBuildError::InvalidFileCount);
        }
        let mut total_bytes = 0_usize;
        let mut admitted = BTreeMap::new();
        let mut writable_paths = Vec::new();
        for file in files {
            let file = StoredRepositoryFile::from(file);
            validate_relative_path(&file.path)?;
            let file_bytes = file.content.len();
            if file_bytes > limits.max_file_bytes {
                return Err(SealedRepositoryBuildError::FileTooLarge { path: file.path });
            }
            total_bytes = total_bytes
                .checked_add(file_bytes)
                .ok_or(SealedRepositoryBuildError::RepositoryTooLarge)?;
            if total_bytes > limits.max_total_bytes {
                return Err(SealedRepositoryBuildError::RepositoryTooLarge);
            }
            if file.writable {
                writable_paths.push(file.path.clone());
            }
            let path = file.path.clone();
            if admitted.insert(path.clone(), file).is_some() {
                return Err(SealedRepositoryBuildError::DuplicatePath { path });
            }
        }
        validate_path_tree(admitted.keys()).map_err(|(first, second)| {
            SealedRepositoryBuildError::PathConflict { first, second }
        })?;
        if writable_paths.is_empty() {
            return Err(SealedRepositoryBuildError::NoWritableFiles);
        }
        for root in &writable_roots {
            validate_writable_root(root)?;
        }
        writable_roots.sort();
        writable_roots.dedup();
        let readable_paths = admitted.keys().cloned().collect::<Vec<_>>();
        let definitions =
            tool_definitions(&readable_paths, &writable_paths, &writable_roots, limits)?;
        let baseline_modes = admitted
            .keys()
            .map(|path| (path.clone(), REGULAR_FILE_MODE))
            .collect::<BTreeMap<_, _>>();
        let origins = admitted
            .keys()
            .map(|path| (path.clone(), Some(path.clone())))
            .collect::<BTreeMap<_, _>>();
        Ok(Self {
            complete: None,
            baseline_files: admitted.clone(),
            baseline_modes: baseline_modes.clone(),
            files: admitted,
            file_modes: baseline_modes,
            origins,
            writable_roots,
            limits,
            definitions,
            verifier,
            verifier_status: CodingVerifierStatus::NotRun,
            verification_history: Vec::new(),
            context_route_policy: None,
        })
    }

    /// Enable the deterministic direct/connected-batch/sliced selector for
    /// this production coding environment. Existing historical fixtures stay
    /// on their exact prior sliced behavior unless explicitly enabled.
    #[must_use]
    pub const fn with_context_routing(mut self, policy: CodingContextRoutePolicy) -> Self {
        self.context_route_policy = Some(policy);
        self
    }

    /// Historical text projection. Complete-mode callers must use the full
    /// snapshot; refusing this API prevents silent binary/directory omission.
    pub fn files(&self) -> Result<Vec<SealedRepositoryFile>, SealedRepositoryCallError> {
        if self.complete.is_some() {
            return Err(SealedRepositoryCallError::CompleteSnapshotRequired);
        }
        self.text_files()
    }

    /// Explicit bounded text projection; fails on any binary or oversized file.
    /// This is for text consumers, never candidate identity or materialization.
    pub fn text_files(&self) -> Result<Vec<SealedRepositoryFile>, SealedRepositoryCallError> {
        self.files
            .values()
            .map(|file| {
                Ok(SealedRepositoryFile {
                    path: file.path.clone(),
                    content: self.file_text(file)?,
                    writable: file.writable,
                })
            })
            .collect()
    }

    #[must_use]
    pub fn artifacts(&self) -> Vec<crate::RepositoryArtifact> {
        self.files
            .values()
            .map(|file| crate::RepositoryArtifact {
                path: file.path.clone(),
                content_sha256: file.content.sha256(),
                bytes: file.content.len() as u64,
                mode: self.file_modes[&file.path],
                writable: file.writable,
            })
            .collect()
    }

    fn file_text(&self, file: &StoredRepositoryFile) -> Result<String, SealedRepositoryCallError> {
        match &file.content {
            RepositoryContent::Text(text) => Ok(text.clone()),
            RepositoryContent::Artifact { sha256, bytes } => {
                if *bytes > self.limits.max_file_bytes {
                    return Err(SealedRepositoryCallError::FileTooLarge);
                }
                let storage = self
                    .complete
                    .as_ref()
                    .ok_or(SealedRepositoryCallError::InvalidCandidateState)?;
                let data = storage
                    .evidence
                    .read_verified(*sha256, *bytes as u64, self.limits.max_file_bytes as u64)
                    .map_err(|_| SealedRepositoryCallError::ArtifactUnavailable)?;
                let text = String::from_utf8(data)
                    .map_err(|_| SealedRepositoryCallError::BinaryContent)?;
                if text.contains('\0') {
                    return Err(SealedRepositoryCallError::BinaryContent);
                }
                Ok(text)
            }
        }
    }

    fn inline_text(&self, file: &StoredRepositoryFile, remaining: &mut usize) -> Option<String> {
        if file.content.len() > *remaining {
            return None;
        }
        let text = self.file_text(file).ok()?;
        *remaining -= text.len();
        Some(text)
    }

    fn retain_text(&self, text: String) -> Result<RepositoryContent, SealedRepositoryCallError> {
        if text.len() > self.limits.max_file_bytes {
            return Err(SealedRepositoryCallError::FileTooLarge);
        }
        if let Some(storage) = &self.complete {
            let receipt = storage
                .evidence
                .put_bytes(text.as_bytes())
                .map_err(|_| SealedRepositoryCallError::ArtifactUnavailable)?;
            Ok(RepositoryContent::Artifact {
                sha256: receipt.sha256,
                bytes: text.len(),
            })
        } else {
            Ok(RepositoryContent::Text(text))
        }
    }

    fn effective_limits(&self) -> SealedRepositoryLimits {
        self.complete
            .as_ref()
            .map_or(self.limits, |storage| SealedRepositoryLimits {
                max_file_bytes: usize::try_from(storage.limits.max_file_bytes)
                    .expect("admitted artifact limit"),
                max_total_bytes: usize::try_from(storage.limits.max_total_bytes)
                    .expect("admitted artifact limit"),
            })
    }

    #[must_use]
    pub fn candidate_sha256(&self) -> Sha256Digest {
        self.complete_snapshot().map_or_else(
            || snapshot_digest(&self.files, &self.file_modes),
            |snapshot| snapshot.sha256(),
        )
    }

    #[must_use]
    pub fn file_mode(&self, path: &str) -> Option<u32> {
        self.file_modes.get(path).copied()
    }

    #[must_use]
    pub fn verifier(&self) -> &V {
        &self.verifier
    }

    #[must_use]
    pub fn verifier_mut(&mut self) -> &mut V {
        &mut self.verifier
    }

    #[must_use]
    pub fn verification_history(&self) -> &[CandidateVerification] {
        &self.verification_history
    }

    /// Bind a semantic worker proposal to the exact active candidate. The
    /// resulting identities are controller-owned and never need to be copied
    /// through model context.
    ///
    /// # Errors
    ///
    /// Returns a no-effect call error when a named source is absent.
    pub fn bind_transaction_proposal(
        &self,
        proposal: SealedRepositoryTransactionProposal,
    ) -> Result<SealedRepositoryTransaction, SealedRepositoryCallError> {
        if proposal.operations.is_empty() || proposal.operations.len() > MAX_TRANSACTION_OPERATIONS
        {
            return Err(SealedRepositoryCallError::InvalidArguments);
        }
        let mut operations = Vec::with_capacity(proposal.operations.len());
        for operation in proposal.operations {
            operations.push(match operation {
                SealedRepositoryTransactionProposalOperation::Add {
                    path,
                    content,
                    mode,
                } => SealedRepositoryTransactionOperation::Add {
                    path,
                    content,
                    mode,
                },
                SealedRepositoryTransactionProposalOperation::Modify {
                    path,
                    edits,
                    new_mode,
                } => {
                    let (expected_file_sha256, expected_mode) = self.active_preimage(&path)?;
                    SealedRepositoryTransactionOperation::Modify {
                        path,
                        expected_file_sha256,
                        expected_mode,
                        edits,
                        new_mode,
                    }
                }
                SealedRepositoryTransactionProposalOperation::Delete { path } => {
                    let (expected_file_sha256, expected_mode) = self.active_preimage(&path)?;
                    SealedRepositoryTransactionOperation::Delete {
                        path,
                        expected_file_sha256,
                        expected_mode,
                    }
                }
                SealedRepositoryTransactionProposalOperation::Rename {
                    from_path,
                    to_path,
                    edits,
                    new_mode,
                } => {
                    let (expected_file_sha256, expected_mode) = self.active_preimage(&from_path)?;
                    SealedRepositoryTransactionOperation::Rename {
                        from_path,
                        to_path,
                        expected_file_sha256,
                        expected_mode,
                        edits,
                        new_mode,
                    }
                }
                SealedRepositoryTransactionProposalOperation::ModeChange { path, new_mode } => {
                    let (expected_file_sha256, expected_mode) = self.active_preimage(&path)?;
                    SealedRepositoryTransactionOperation::ModeChange {
                        path,
                        expected_file_sha256,
                        expected_mode,
                        new_mode,
                    }
                }
            });
        }
        Ok(SealedRepositoryTransaction {
            expected_candidate_sha256: self.candidate_sha256(),
            operations,
        })
    }

    fn active_preimage(
        &self,
        path: &str,
    ) -> Result<(Sha256Digest, u32), SealedRepositoryCallError> {
        let file = self
            .files
            .get(path)
            .ok_or(SealedRepositoryCallError::UnadmittedPath)?;
        let mode = self
            .file_modes
            .get(path)
            .copied()
            .ok_or(SealedRepositoryCallError::InvalidCandidateState)?;
        Ok((file.content.sha256(), mode))
    }

    fn transaction(&mut self, arguments: &Value) -> Result<Value, SealedRepositoryCallError> {
        let proposal =
            serde_json::from_value::<SealedRepositoryTransactionProposal>(arguments.clone())
                .map_err(|_| SealedRepositoryCallError::InvalidArguments)?;
        let transaction = self.bind_transaction_proposal(proposal)?;
        self.apply_transaction(&transaction)
    }

    /// Preflight and atomically apply one exact multi-file transition.
    /// Nothing in the active candidate changes unless every operation and the
    /// complete resulting repository pass validation.
    ///
    /// # Errors
    ///
    /// Returns a typed no-effect error for stale identities, path/capability
    /// conflicts, invalid edits or modes, and candidate limit violations.
    #[allow(clippy::too_many_lines)] // Keep one auditable atomic preflight/commit boundary.
    pub fn apply_transaction(
        &mut self,
        transaction: &SealedRepositoryTransaction,
    ) -> Result<Value, SealedRepositoryCallError> {
        let previous_candidate_sha256 = self.candidate_sha256();
        if transaction.expected_candidate_sha256 != previous_candidate_sha256 {
            return Err(SealedRepositoryCallError::StaleCandidate);
        }
        if transaction.operations.is_empty()
            || transaction.operations.len() > MAX_TRANSACTION_OPERATIONS
        {
            return Err(SealedRepositoryCallError::InvalidArguments);
        }

        let mut claimed_paths = BTreeSet::<String>::new();
        for operation in &transaction.operations {
            for path in transaction_operation_paths(operation) {
                validate_runtime_path(path)?;
                if claimed_paths
                    .iter()
                    .any(|claimed| paths_conflict(claimed, path))
                {
                    return Err(SealedRepositoryCallError::TransactionPathConflict);
                }
                claimed_paths.insert(path.to_owned());
            }
        }

        let mut next_files = self.files.clone();
        let mut next_modes = self.file_modes.clone();
        let mut next_origins = self.origins.clone();
        let mut results = Vec::with_capacity(transaction.operations.len());

        for operation in &transaction.operations {
            match operation {
                SealedRepositoryTransactionOperation::Add {
                    path,
                    content,
                    mode,
                } => {
                    validate_mode(*mode)?;
                    self.validate_destination(path)?;
                    if self.files.contains_key(path) {
                        return Err(SealedRepositoryCallError::DestinationExists);
                    }
                    next_files.insert(
                        path.clone(),
                        StoredRepositoryFile {
                            path: path.clone(),
                            content: self.retain_text(content.clone())?,
                            writable: true,
                        },
                    );
                    next_modes.insert(path.clone(), *mode);
                    next_origins.insert(path.clone(), None);
                    results.push(json!({
                        "kind": "add",
                        "path": path,
                        "bytes": content.len(),
                        "mode": mode,
                    }));
                }
                SealedRepositoryTransactionOperation::Modify {
                    path,
                    expected_file_sha256,
                    expected_mode,
                    edits,
                    new_mode,
                } => {
                    let file = self.validate_transaction_source(
                        path,
                        *expected_file_sha256,
                        *expected_mode,
                    )?;
                    let mode = new_mode.unwrap_or(*expected_mode);
                    validate_mode(mode)?;
                    let previous_text = self.file_text(file)?;
                    let content = apply_text_edits(&previous_text, edits, true)?;
                    if content == previous_text && mode == *expected_mode {
                        return Err(SealedRepositoryCallError::NoEffect);
                    }
                    next_files
                        .get_mut(path)
                        .ok_or(SealedRepositoryCallError::InvalidCandidateState)?
                        .content = self.retain_text(content.clone())?;
                    next_modes.insert(path.clone(), mode);
                    results.push(json!({
                        "kind": "modify",
                        "path": path,
                        "bytes": content.len(),
                        "mode": mode,
                        "edit_count": edits.len(),
                    }));
                }
                SealedRepositoryTransactionOperation::Delete {
                    path,
                    expected_file_sha256,
                    expected_mode,
                } => {
                    self.validate_transaction_source(path, *expected_file_sha256, *expected_mode)?;
                    next_files.remove(path);
                    next_modes.remove(path);
                    next_origins.remove(path);
                    results.push(json!({"kind": "delete", "path": path}));
                }
                SealedRepositoryTransactionOperation::Rename {
                    from_path,
                    to_path,
                    expected_file_sha256,
                    expected_mode,
                    edits,
                    new_mode,
                } => {
                    let file = self.validate_transaction_source(
                        from_path,
                        *expected_file_sha256,
                        *expected_mode,
                    )?;
                    self.validate_destination(to_path)?;
                    if self.files.contains_key(to_path) {
                        return Err(SealedRepositoryCallError::DestinationExists);
                    }
                    let mode = new_mode.unwrap_or(*expected_mode);
                    validate_mode(mode)?;
                    let content = if edits.is_empty() {
                        file.content.clone()
                    } else {
                        self.retain_text(apply_text_edits(&self.file_text(file)?, edits, false)?)?
                    };
                    let mut moved = next_files
                        .remove(from_path)
                        .ok_or(SealedRepositoryCallError::InvalidCandidateState)?;
                    moved.path.clone_from(to_path);
                    moved.content.clone_from(&content);
                    next_files.insert(to_path.clone(), moved);
                    next_modes.remove(from_path);
                    next_modes.insert(to_path.clone(), mode);
                    let origin = next_origins
                        .remove(from_path)
                        .ok_or(SealedRepositoryCallError::InvalidCandidateState)?;
                    next_origins.insert(to_path.clone(), origin);
                    results.push(json!({
                        "kind": "rename",
                        "from_path": from_path,
                        "to_path": to_path,
                        "bytes": content.len(),
                        "mode": mode,
                        "edit_count": edits.len(),
                    }));
                }
                SealedRepositoryTransactionOperation::ModeChange {
                    path,
                    expected_file_sha256,
                    expected_mode,
                    new_mode,
                } => {
                    self.validate_transaction_source(path, *expected_file_sha256, *expected_mode)?;
                    validate_mode(*new_mode)?;
                    if new_mode == expected_mode {
                        return Err(SealedRepositoryCallError::NoEffect);
                    }
                    next_modes.insert(path.clone(), *new_mode);
                    results.push(json!({
                        "kind": "mode_change",
                        "path": path,
                        "mode": new_mode,
                    }));
                }
            }
        }

        validate_candidate_state(
            &next_files,
            &next_modes,
            self.effective_limits(),
            self.complete
                .as_ref()
                .map_or(MAX_REPOSITORY_FILES, |storage| storage.limits.max_files),
        )?;
        let next_directories = self.transaction_directories(&next_files)?;
        let candidate_sha256 = if let Some(directories) = &next_directories {
            self.build_complete_snapshot(&next_files, &next_modes, directories)?
                .sha256()
        } else {
            snapshot_digest(&next_files, &next_modes)
        };
        if candidate_sha256 == previous_candidate_sha256 {
            return Err(SealedRepositoryCallError::NoEffect);
        }
        let readable_paths = next_files.keys().cloned().collect::<Vec<_>>();
        let writable_paths = next_files
            .values()
            .filter(|file| file.writable)
            .map(|file| file.path.clone())
            .collect::<Vec<_>>();
        let definitions = tool_definitions(
            &readable_paths,
            &writable_paths,
            &self.writable_roots,
            self.limits,
        )
        .map_err(|_| SealedRepositoryCallError::InvalidCandidateState)?;

        if let (Some(storage), Some(directories)) = (&mut self.complete, next_directories) {
            storage.directories = directories;
        }
        self.files = next_files;
        self.file_modes = next_modes;
        self.origins = next_origins;
        self.definitions = definitions;
        self.verifier_status = CodingVerifierStatus::NotRun;
        Ok(json!({
            "status": "applied",
            "candidate": "current-candidate",
            "operation_count": results.len(),
            "operations": results,
        }))
    }

    fn validate_transaction_source(
        &self,
        path: &str,
        expected_file_sha256: Sha256Digest,
        expected_mode: u32,
    ) -> Result<&StoredRepositoryFile, SealedRepositoryCallError> {
        validate_runtime_path(path)?;
        let file = self
            .files
            .get(path)
            .ok_or(SealedRepositoryCallError::UnadmittedPath)?;
        if !file.writable {
            return Err(SealedRepositoryCallError::ReadOnlyPath);
        }
        if file.content.sha256() != expected_file_sha256 {
            return Err(SealedRepositoryCallError::StaleCandidate);
        }
        if self.file_modes.get(path).copied() != Some(expected_mode) {
            return Err(SealedRepositoryCallError::StaleMode);
        }
        Ok(file)
    }

    fn validate_destination(&self, path: &str) -> Result<(), SealedRepositoryCallError> {
        if self
            .writable_roots
            .iter()
            .any(|root| path_is_within_root(path, root))
        {
            Ok(())
        } else {
            Err(SealedRepositoryCallError::UnadmittedDestination)
        }
    }

    fn list(&self) -> Value {
        Value::Array(
            self.files
                .values()
                .map(|file| {
                    json!({
                        "path": file.path,
                        "bytes": file.content.len(),
                        "mode": self.file_modes[&file.path],
                        "writable": file.writable,
                    })
                })
                .collect(),
        )
    }

    fn read(&self, arguments: &Value) -> Result<Value, SealedRepositoryCallError> {
        let path = argument_text(arguments, "path")?;
        let file = self
            .files
            .get(path)
            .ok_or(SealedRepositoryCallError::UnadmittedPath)?;
        let content = match self.file_text(file) {
            Ok(text) => Some(text),
            Err(
                SealedRepositoryCallError::BinaryContent | SealedRepositoryCallError::FileTooLarge,
            ) => None,
            Err(error) => return Err(error),
        };
        let mut result = json!({
            "path": file.path,
            "content": content,
            "bytes": file.content.len(),
            "mode": self.file_modes[&file.path],
            "writable": file.writable,
        });
        if content.is_none() {
            result["artifact"] =
                json!({"sha256": file.content.sha256(), "bytes": file.content.len()});
        }
        Ok(result)
    }

    fn replace(&mut self, arguments: &Value) -> Result<Value, SealedRepositoryCallError> {
        let path = argument_text(arguments, "path")?;
        let content = argument_text(arguments, "content")?;
        let previous_len = self
            .files
            .get(path)
            .ok_or(SealedRepositoryCallError::UnadmittedPath)?
            .content
            .len();
        if !self.files[path].writable {
            return Err(SealedRepositoryCallError::ReadOnlyPath);
        }
        if content.len() > self.limits.max_file_bytes {
            return Err(SealedRepositoryCallError::FileTooLarge);
        }
        let current_total = total_bytes(self.files.values())?;
        let next_total = current_total
            .checked_sub(previous_len)
            .and_then(|value| value.checked_add(content.len()))
            .ok_or(SealedRepositoryCallError::RepositoryTooLarge)?;
        if next_total > self.effective_limits().max_total_bytes {
            return Err(SealedRepositoryCallError::RepositoryTooLarge);
        }
        let retained = self.retain_text(content.to_owned())?;
        self.files.get_mut(path).expect("path was checked").content = retained;
        self.verifier_status = CodingVerifierStatus::NotRun;
        Ok(json!({
            "path": path,
            "candidate": "current-candidate",
            "bytes": content.len(),
        }))
    }

    fn edit(&mut self, arguments: &Value) -> Result<Value, SealedRepositoryCallError> {
        let path = argument_text(arguments, "path")?;
        let expected_file_sha256 = arguments
            .get("expected_file_sha256")
            .and_then(Value::as_str);
        let old = argument_text(arguments, "old")?;
        let new = argument_text(arguments, "new")?;
        let file = self
            .files
            .get(path)
            .ok_or(SealedRepositoryCallError::UnadmittedPath)?;
        if !file.writable {
            return Err(SealedRepositoryCallError::ReadOnlyPath);
        }
        let source_text = self.file_text(file)?;
        let previous_file_sha256 = file.content.sha256();
        if expected_file_sha256.is_some_and(|expected| previous_file_sha256.to_string() != expected)
        {
            return Err(SealedRepositoryCallError::StaleCandidate);
        }
        if old.is_empty() {
            return Err(SealedRepositoryCallError::EmptyEdit);
        }
        let mut matches = source_text.match_indices(old);
        let Some((start, _)) = matches.next() else {
            return Err(SealedRepositoryCallError::NonUniqueEdit);
        };
        if matches.next().is_some() {
            return Err(SealedRepositoryCallError::NonUniqueEdit);
        }
        let next_len = file
            .content
            .len()
            .checked_sub(old.len())
            .and_then(|value| value.checked_add(new.len()))
            .ok_or(SealedRepositoryCallError::FileTooLarge)?;
        if next_len > self.limits.max_file_bytes {
            return Err(SealedRepositoryCallError::FileTooLarge);
        }
        let current_total = total_bytes(self.files.values())?;
        let next_total = current_total
            .checked_sub(file.content.len())
            .and_then(|value| value.checked_add(next_len))
            .ok_or(SealedRepositoryCallError::RepositoryTooLarge)?;
        if next_total > self.effective_limits().max_total_bytes {
            return Err(SealedRepositoryCallError::RepositoryTooLarge);
        }

        let mut next = String::with_capacity(next_len);
        next.push_str(&source_text[..start]);
        next.push_str(new);
        next.push_str(&source_text[start + old.len()..]);
        let retained = self.retain_text(next)?;
        let file = self.files.get_mut(path).expect("path was checked");
        file.content = retained;
        self.verifier_status = CodingVerifierStatus::NotRun;
        let bytes = file.content.len();
        Ok(json!({
            "path": path,
            "candidate": "current-candidate",
            "bytes": bytes,
        }))
    }

    fn edit_batch(&mut self, arguments: &Value) -> Result<Value, SealedRepositoryCallError> {
        let path = argument_text(arguments, "path")?;
        let expected_file_sha256 = arguments
            .get("expected_file_sha256")
            .and_then(Value::as_str);
        let edits = arguments
            .get("edits")
            .and_then(Value::as_array)
            .filter(|edits| !edits.is_empty() && edits.len() <= MAX_BATCH_EDITS)
            .ok_or(SealedRepositoryCallError::InvalidArguments)?;
        let file = self
            .files
            .get(path)
            .ok_or(SealedRepositoryCallError::UnadmittedPath)?;
        if !file.writable {
            return Err(SealedRepositoryCallError::ReadOnlyPath);
        }
        let source_text = self.file_text(file)?;
        let previous_file_sha256 = file.content.sha256();
        if expected_file_sha256.is_some_and(|expected| previous_file_sha256.to_string() != expected)
        {
            return Err(SealedRepositoryCallError::StaleCandidate);
        }

        let mut replacements = Vec::with_capacity(edits.len());
        let mut next_len = file.content.len();
        for edit in edits {
            let old = argument_text(edit, "old")?;
            let new = argument_text(edit, "new")?;
            if edit.as_object().is_none_or(|edit| edit.len() != 2) {
                return Err(SealedRepositoryCallError::InvalidArguments);
            }
            if old.is_empty() {
                return Err(SealedRepositoryCallError::EmptyEdit);
            }
            let mut matches = source_text.match_indices(old);
            let Some((start, _)) = matches.next() else {
                return Err(SealedRepositoryCallError::NonUniqueEdit);
            };
            if matches.next().is_some() {
                return Err(SealedRepositoryCallError::NonUniqueEdit);
            }
            next_len = next_len
                .checked_sub(old.len())
                .and_then(|value| value.checked_add(new.len()))
                .ok_or(SealedRepositoryCallError::FileTooLarge)?;
            replacements.push((start, start + old.len(), new));
        }
        replacements.sort_unstable_by_key(|(start, _, _)| *start);
        if replacements.windows(2).any(|edits| edits[0].1 > edits[1].0) {
            return Err(SealedRepositoryCallError::OverlappingEdits);
        }
        if next_len > self.limits.max_file_bytes {
            return Err(SealedRepositoryCallError::FileTooLarge);
        }
        let current_total = total_bytes(self.files.values())?;
        let next_total = current_total
            .checked_sub(file.content.len())
            .and_then(|value| value.checked_add(next_len))
            .ok_or(SealedRepositoryCallError::RepositoryTooLarge)?;
        if next_total > self.effective_limits().max_total_bytes {
            return Err(SealedRepositoryCallError::RepositoryTooLarge);
        }

        let mut next = source_text;
        for (start, end, new) in replacements.into_iter().rev() {
            next.replace_range(start..end, new);
        }
        let retained = self.retain_text(next)?;
        let file = self.files.get_mut(path).expect("path was checked");
        file.content = retained;
        self.verifier_status = CodingVerifierStatus::NotRun;
        let bytes = file.content.len();
        Ok(json!({
            "path": path,
            "candidate": "current-candidate",
            "bytes": bytes,
            "edit_count": edits.len(),
        }))
    }
}

impl<V> SealedRepositoryEnvironment<V>
where
    V: CandidateVerifier,
{
    fn run_candidate_verifier(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(Sha256Digest, CandidateVerification), SealedRepositoryExecutionError<V::Error>>
    {
        if self.verification_history.len() >= MAX_VERIFICATION_HISTORY {
            return Err(SealedRepositoryExecutionError::Call(
                SealedRepositoryCallError::VerificationHistoryFull,
            ));
        }
        let candidate_sha256 = self.candidate_sha256();
        let verification = if let Some(snapshot) = self.complete_snapshot() {
            let storage = self.complete.as_ref().expect("snapshot requires storage");
            self.verifier
                .verify_snapshot(&snapshot, &storage.evidence, cancelled)
                .map_err(SealedRepositoryExecutionError::SnapshotVerifier)?
        } else {
            self.verifier
                .verify_with_modes(&self.files()?, &self.file_modes, cancelled)
                .map_err(SealedRepositoryExecutionError::Verifier)?
        };
        let evidence_bytes = serde_json::to_vec(&verification.evidence).map_err(|_| {
            SealedRepositoryExecutionError::Call(SealedRepositoryCallError::InvalidVerification)
        })?;
        if verification.summary.is_empty()
            || verification.summary.len() > 64 * 1024
            || evidence_bytes.len() > MAX_VERIFICATION_EVIDENCE_BYTES
        {
            return Err(SealedRepositoryExecutionError::Call(
                SealedRepositoryCallError::InvalidVerification,
            ));
        }
        self.verifier_status = if verification.passed {
            CodingVerifierStatus::Passed
        } else {
            CodingVerifierStatus::Failed
        };
        self.verification_history.push(verification.clone());
        Ok((candidate_sha256, verification))
    }
}

impl<V> CodingQualificationEnvironment for SealedRepositoryEnvironment<V>
where
    V: CandidateVerifier,
{
    type Error = SealedRepositoryExecutionError<V::Error>;

    fn tool_definitions(&self) -> &[ToolDefinition] {
        &self.definitions
    }

    fn tool_concurrency(&self, call: &ToolCallProposal) -> CodingToolConcurrency {
        match call.name.as_str() {
            REPOSITORY_LIST_TOOL | REPOSITORY_READ_TOOL => CodingToolConcurrency::ParallelReadOnly,
            _ => CodingToolConcurrency::Exclusive,
        }
    }

    fn execute(
        &mut self,
        call: &ToolCallProposal,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        match call.name.as_str() {
            REPOSITORY_LIST_TOOL => Ok(self.list()),
            REPOSITORY_READ_TOOL => self.read(&call.arguments).map_err(Into::into),
            REPOSITORY_EDIT_TOOL => self.edit(&call.arguments).map_err(Into::into),
            REPOSITORY_EDIT_BATCH_TOOL => self.edit_batch(&call.arguments).map_err(Into::into),
            REPOSITORY_REPLACE_TOOL => self.replace(&call.arguments).map_err(Into::into),
            REPOSITORY_TRANSACTION_TOOL => self.transaction(&call.arguments).map_err(Into::into),
            REPOSITORY_TEST_TOOL => {
                let (_, verification) = self.run_candidate_verifier(cancelled)?;
                let passed = verification.passed;
                Ok(json!({
                    "passed": passed,
                    "summary": verification.summary,
                    "candidate": "current-candidate",
                }))
            }
            _ => Err(SealedRepositoryExecutionError::Call(
                SealedRepositoryCallError::UnknownTool,
            )),
        }
    }

    fn recoverable_execution_failure(
        &self,
        call: &ToolCallProposal,
        error: &Self::Error,
    ) -> Option<Value> {
        let SealedRepositoryExecutionError::Call(error) = error else {
            return None;
        };
        let (error_code, detail) = error.model_recovery()?;
        Some(json!({
            "status": "failed",
            "error_code": error_code,
            "recoverable": true,
            "tool": call.name,
            "detail": detail,
            "candidate": "current-candidate",
            "verifier_status": self.verifier_status,
        }))
    }

    fn recoverable_tool_problem_observation(
        &self,
        call: &ToolCallProposal,
        result: &Value,
    ) -> Option<CodingRepairProblemObservation> {
        if result.get("status").and_then(Value::as_str) != Some("failed")
            || result.get("recoverable").and_then(Value::as_bool) != Some(true)
        {
            return None;
        }
        let error_code = result.get("error_code").and_then(Value::as_str)?;
        let target_path = call
            .arguments
            .get("path")
            .and_then(Value::as_str)
            .or_else(|| {
                call.arguments
                    .get("operations")
                    .and_then(Value::as_array)
                    .and_then(|operations| operations.first())
                    .and_then(|operation| {
                        operation.get("path").or_else(|| operation.get("from_path"))
                    })
                    .and_then(Value::as_str)
            })
            .unwrap_or("current-candidate");
        Some(CodingRepairProblemObservation {
            lineage: json!({
                "kind": "sealed_repository_recoverable_tool_problem_v1",
                "tool": call.name,
                "error_code": error_code,
                "target_path": target_path,
                "candidate": "current-candidate",
            }),
            observation: json!({
                "kind": "sealed_repository_no_effect_tool_failure_v1",
                "verifier_status": self.verifier_status,
            }),
        })
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.verifier_status
    }

    fn pre_completion_candidate(&self) -> Option<CodingPreCompletionCandidate> {
        if self.verifier_status != CodingVerifierStatus::Passed {
            return None;
        }
        let latest = self.verification_history.last()?;
        if !latest.passed {
            return None;
        }
        let mut artifact_manifest = self
            .files
            .values()
            .map(|file| {
                json!({
                    "path": file.path,
                    "bytes": file.content.len(),
                    "file_sha256": file.content.sha256(),
                    "mode": self.file_modes[&file.path],
                    "writable": file.writable,
                })
            })
            .collect::<Vec<_>>();
        let mut inline_budget = MAX_TOTAL_BYTES_HARD;
        let mut candidate_material = self
            .files
            .values()
            .map(|file| {
                json!({
                    "path": file.path,
                    "content": self.inline_text(file, &mut inline_budget),
                    "file_sha256": file.content.sha256(),
                    "bytes": file.content.len(),
                    "mode": self.file_modes[&file.path],
                    "writable": file.writable,
                })
            })
            .collect::<Vec<_>>();
        if let Some(storage) = &self.complete {
            for (path, mode) in &storage.directories {
                let directory = json!({"kind": "directory", "path": path, "mode": mode});
                artifact_manifest.push(directory.clone());
                candidate_material.push(directory);
            }
        }
        Some(CodingPreCompletionCandidate {
            candidate_revision_sha256: self.candidate_sha256(),
            artifact_manifest: Value::Array(artifact_manifest),
            candidate_material: Value::Array(candidate_material),
            unresolved_observations: Value::Array(Vec::new()),
            deterministic_checks: json!({
                "latest_verifier_passed": latest.passed,
                "latest_verifier_summary": latest.summary,
                "latest_verifier_evidence": latest.evidence,
                "verification_sequence": self.verification_history.len(),
            }),
        })
    }

    fn sliced_pre_completion_source(&self) -> Option<CodingSlicedAuditSource> {
        if self.verifier_status != CodingVerifierStatus::Passed {
            return None;
        }
        // The legacy sliced audit contract represents files only. Directory
        // transitions use the complete direct-audit manifest instead.
        if self
            .complete
            .as_ref()
            .is_some_and(|storage| storage.directories != storage.baseline_directories)
        {
            return None;
        }
        let inline_bytes = self
            .files
            .values()
            .chain(self.baseline_files.values())
            .fold(0_usize, |total, file| {
                total.saturating_add(file.content.len().min(self.limits.max_file_bytes))
            });
        if inline_bytes > MAX_TOTAL_BYTES_HARD {
            return None;
        }
        let mut consumed_baseline = BTreeSet::new();
        let mut files = self
            .files
            .iter()
            .map(|(path, after)| {
                let recorded_origin = self.origins.get(path).and_then(Clone::clone);
                // If a later transaction reuses a baseline path, compare that
                // path directly and retain the other origin as a deletion.
                let before_path = if self.baseline_files.contains_key(path)
                    && recorded_origin.as_deref() != Some(path)
                {
                    Some(path.clone())
                } else {
                    recorded_origin.filter(|origin| self.baseline_files.contains_key(origin))
                };
                let before = before_path
                    .as_ref()
                    .and_then(|origin| self.baseline_files.get(origin));
                if let Some(origin) = &before_path {
                    consumed_baseline.insert(origin.clone());
                }
                CodingAuditSourceFile {
                    path: path.clone(),
                    prior_path: before_path
                        .as_ref()
                        .filter(|origin| *origin != path)
                        .cloned(),
                    before_content: before.and_then(|file| self.file_text(file).ok()),
                    after_content: self.file_text(after).ok(),
                    before_sha256: before.map(|file| file.content.sha256()),
                    after_sha256: Some(after.content.sha256()),
                    before_bytes: before
                        .map(|file| u64::try_from(file.content.len()).unwrap_or(u64::MAX)),
                    after_bytes: Some(u64::try_from(after.content.len()).unwrap_or(u64::MAX)),
                    before_mode: before_path
                        .as_ref()
                        .and_then(|origin| self.baseline_modes.get(origin).copied()),
                    after_mode: self.file_modes.get(path).copied(),
                    binary: self.file_text(after).is_err()
                        || before.is_some_and(|file| self.file_text(file).is_err()),
                    generated: false,
                }
            })
            .collect::<Vec<_>>();
        files.extend(
            self.baseline_files
                .iter()
                .filter(|(path, _)| !consumed_baseline.contains(*path))
                .map(|(path, before)| CodingAuditSourceFile {
                    path: path.clone(),
                    prior_path: None,
                    before_content: self.file_text(before).ok(),
                    after_content: None,
                    before_sha256: Some(before.content.sha256()),
                    after_sha256: None,
                    before_bytes: Some(u64::try_from(before.content.len()).unwrap_or(u64::MAX)),
                    after_bytes: None,
                    before_mode: self.baseline_modes.get(path).copied(),
                    after_mode: None,
                    binary: self.file_text(before).is_err(),
                    generated: false,
                }),
        );
        files.sort_by(|left, right| left.path.cmp(&right.path));
        Some(CodingSlicedAuditSource::new(
            self.candidate_sha256(),
            self.complete.as_ref().map_or_else(
                || snapshot_digest(&self.baseline_files, &self.baseline_modes),
                |storage| {
                    self.build_complete_snapshot(
                        &self.baseline_files,
                        &self.baseline_modes,
                        &storage.baseline_directories,
                    )
                    .expect("validated baseline")
                    .sha256()
                },
            ),
            true,
            files,
        ))
    }

    fn pre_completion_context_route(
        &self,
        source: &CodingSlicedAuditSource,
    ) -> Option<CodingContextRoute> {
        let policy = self.context_route_policy?;
        let changed = source
            .files
            .iter()
            .filter(|file| {
                file.before_sha256 != file.after_sha256
                    || file.before_mode != file.after_mode
                    || file
                        .prior_path
                        .as_ref()
                        .is_some_and(|prior| prior != &file.path)
            })
            .collect::<Vec<_>>();
        let changed_bytes = changed.iter().fold(0_usize, |total, file| {
            let before = file
                .before_bytes
                .and_then(|bytes| usize::try_from(bytes).ok())
                .unwrap_or(0);
            let after = file
                .after_bytes
                .and_then(|bytes| usize::try_from(bytes).ok())
                .unwrap_or(0);
            total.saturating_add(before).saturating_add(after)
        });
        let syntax_supported = changed.iter().all(|file| {
            !file.binary
                && !file.generated
                && sliced_syntax_supported(&file.path)
                && file
                    .prior_path
                    .as_ref()
                    .is_none_or(|path| sliced_syntax_supported(path))
        });
        Some(
            select_coding_context_route(
                CodingChangeProfile {
                    changed_files: changed.len(),
                    changed_bytes,
                    // One admitted repository transaction is the exact
                    // connected mutation boundary for this environment.
                    connected: source.consequential,
                    syntax_supported,
                },
                policy,
            )
            .unwrap_or(CodingContextRoute::Sliced),
        )
    }

    fn independently_verify_completion(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<CodingCompletionVerification>, Self::Error> {
        let (candidate_revision_sha256, verification) = self.run_candidate_verifier(cancelled)?;
        Ok(Some(CodingCompletionVerification {
            candidate_revision_sha256,
            passed: verification.passed,
            summary: verification.summary,
            evidence: verification.evidence,
        }))
    }

    fn repair_problem_observation(&self) -> Option<CodingRepairProblemObservation> {
        if self.verifier_status != CodingVerifierStatus::Failed {
            return None;
        }
        let latest = self.verification_history.last()?;
        if latest.passed {
            return None;
        }
        let evidence_bytes = serde_json::to_vec(&latest.evidence).ok()?;
        Some(CodingRepairProblemObservation {
            lineage: json!({
                "kind": "sealed_repository_candidate_correctness_v1",
            }),
            observation: json!({
                "kind": "sealed_repository_verification_failure_v1",
                "verification_sequence": self.verification_history.len(),
                "candidate_sha256": self.candidate_sha256(),
                "summary_sha256": Sha256Digest::hash(latest.summary.as_bytes()),
                "evidence_sha256": Sha256Digest::hash(&evidence_bytes),
            }),
        })
    }

    fn model_context_checkpoint(&self) -> Option<Value> {
        let repository_files = self.files.len();
        let repository_bytes = total_bytes(self.files.values()).ok()?;
        let writable_file_count = self.files.values().filter(|file| file.writable).count();
        let writable_files = self
            .files
            .values()
            .filter(|file| file.writable)
            .take(MAX_CHECKPOINT_WRITABLE_FILES)
            .map(|file| {
                json!({
                    "path": file.path,
                    "bytes": file.content.len(),
                    "file_sha256": file.content.sha256(),
                    "mode": self.file_modes[&file.path],
                })
            })
            .collect::<Vec<_>>();
        let latest_verification = self.verification_history.last().map(|verification| {
            let (summary, summary_truncated) =
                bounded_checkpoint_text(&verification.summary, MAX_CHECKPOINT_SUMMARY_BYTES);
            json!({
                "passed": verification.passed,
                "summary": summary,
                "summary_sha256": Sha256Digest::hash(verification.summary.as_bytes()),
                "summary_truncated": summary_truncated,
            })
        });
        Some(json!({
            "kind": "sealed_repository_checkpoint_v1",
            "candidate_sha256": self.candidate_sha256(),
            "repository_files": repository_files,
            "repository_bytes": repository_bytes,
            "writable_file_count": writable_file_count,
            "writable_files": writable_files,
            "writable_files_omitted": writable_file_count.saturating_sub(
                MAX_CHECKPOINT_WRITABLE_FILES,
            ),
            "verifier_status": self.verifier_status,
            "verification_attempts": self.verification_history.len(),
            "latest_verification": latest_verification,
        }))
    }

    fn qualification_evidence_snapshot(&self) -> Option<Value> {
        let mut inline_budget = MAX_TOTAL_BYTES_HARD;
        let repository_files = self
            .files
            .values()
            .map(|file| {
                let mut retained = serde_json::Map::from_iter([
                    ("path".to_owned(), json!(file.path)),
                    ("bytes".to_owned(), json!(file.content.len())),
                    ("file_sha256".to_owned(), json!(file.content.sha256())),
                    ("writable".to_owned(), json!(file.writable)),
                    ("mode".to_owned(), json!(self.file_modes[&file.path])),
                ]);
                if file.writable {
                    retained.insert(
                        "content".to_owned(),
                        json!(self.inline_text(file, &mut inline_budget)),
                    );
                }
                Value::Object(retained)
            })
            .collect::<Vec<_>>();
        let retained_verifications = self
            .verification_history
            .iter()
            .map(|verification| {
                let evidence = serde_json::to_vec(&verification.evidence).ok()?;
                Some(json!({
                    "passed": verification.passed,
                    "summary_sha256": Sha256Digest::hash(verification.summary.as_bytes()),
                    "evidence_sha256": Sha256Digest::hash(&evidence),
                }))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(json!({
            "kind": "sealed_repository_qualification_evidence_v1",
            "candidate_sha256": self.candidate_sha256(),
            "verifier_status": self.verifier_status,
            "repository_files": repository_files,
            "complete_snapshot": self.complete_snapshot(),
            "retained_verifications": retained_verifications,
        }))
    }
}

fn bounded_checkpoint_text(value: &str, maximum_bytes: usize) -> (String, bool) {
    let mut output = String::with_capacity(value.len().min(maximum_bytes));
    let mut changed = false;
    for character in value.chars() {
        let character = if character.is_control() {
            changed = true;
            ' '
        } else {
            character
        };
        if output.len().saturating_add(character.len_utf8()) > maximum_bytes {
            changed = true;
            break;
        }
        output.push(character);
    }
    let changed = changed || output.len() != value.len();
    (output, changed)
}

fn tool_definitions(
    readable_paths: &[String],
    writable_paths: &[String],
    writable_roots: &[String],
    limits: SealedRepositoryLimits,
) -> Result<Vec<ToolDefinition>, SealedRepositoryBuildError> {
    let max_length = u64::try_from(limits.max_file_bytes)
        .map_err(|_| SealedRepositoryBuildError::InvalidLimits)?;
    Ok(vec![
        tool(
            REPOSITORY_LIST_TOOL,
            "List admitted repository files, digests, sizes, and write status.",
            empty_object_schema(),
        ),
        tool(
            REPOSITORY_READ_TOOL,
            "Read one admitted text file.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"path": {"type": "string", "enum": readable_paths}},
                "required": ["path"],
                "additionalProperties": false
            }),
        ),
        tool(
            REPOSITORY_EDIT_TOOL,
            "Replace one unique exact substring in a writable file. Rust binds the active preimage; no identity needs to be copied.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "path": {"type": "string", "enum": writable_paths},
                    "old": {"type": "string", "minLength": 1, "maxLength": max_length},
                    "new": {"type": "string", "maxLength": max_length}
                },
                "required": ["path", "old", "new"],
                "additionalProperties": false
            }),
        ),
        tool(
            REPOSITORY_EDIT_BATCH_TOOL,
            "Atomically apply 1 through 8 coupled unique, non-overlapping exact replacements to one writable file. Rust binds the active preimage; no edit is applied unless the complete batch is valid.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "path": {"type": "string", "enum": writable_paths},
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_BATCH_EDITS,
                        "items": {
                            "type": "object",
                            "properties": {
                                "old": {"type": "string", "minLength": 1, "maxLength": max_length},
                                "new": {"type": "string", "maxLength": max_length}
                            },
                            "required": ["old", "new"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["path", "edits"],
                "additionalProperties": false
            }),
        ),
        tool(
            REPOSITORY_REPLACE_TOOL,
            "Replace one admitted writable text file with complete content.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "path": {"type": "string", "enum": writable_paths},
                    "content": {"type": "string", "maxLength": max_length}
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }),
        ),
        tool(
            REPOSITORY_TRANSACTION_TOOL,
            &format!(
                "Atomically add, modify, delete, rename, or mode-change a connected set of files. Rust binds exact active preimages and commits only if every operation passes. Admitted destination roots: {}.",
                if writable_roots.is_empty() {
                    "none".to_owned()
                } else {
                    writable_roots.join(", ")
                }
            ),
            transaction_schema(writable_paths, max_length),
        ),
        tool(
            REPOSITORY_TEST_TOOL,
            "Run the fixed deterministic verifier against the current candidate.",
            empty_object_schema(),
        ),
    ])
}

fn transaction_schema(writable_paths: &[String], max_length: u64) -> Value {
    let destination_path = || {
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_PATH_BYTES,
        })
    };
    let source_path = || json!({"type": "string", "enum": writable_paths});
    let mode = || json!({"type": "integer", "enum": [REGULAR_FILE_MODE, EXECUTABLE_FILE_MODE]});
    let edits = || {
        json!({
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_TRANSACTION_EDITS,
            "items": {
                "type": "object",
                "properties": {
                    "old": {"type": "string", "minLength": 1, "maxLength": max_length},
                    "new": {"type": "string", "maxLength": max_length},
                },
                "required": ["old", "new"],
                "additionalProperties": false,
            },
        })
    };
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "operations": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_TRANSACTION_OPERATIONS,
                "items": {
                    "oneOf": [
                        {
                            "type": "object",
                            "properties": {
                                "kind": {"const": "add"},
                                "path": destination_path(),
                                "content": {"type": "string", "maxLength": max_length},
                                "mode": mode(),
                            },
                            "required": ["kind", "path", "content", "mode"],
                            "additionalProperties": false,
                        },
                        {
                            "type": "object",
                            "properties": {
                                "kind": {"const": "modify"},
                                "path": source_path(),
                                "edits": edits(),
                                "new_mode": mode(),
                            },
                            "required": ["kind", "path", "edits"],
                            "additionalProperties": false,
                        },
                        {
                            "type": "object",
                            "properties": {
                                "kind": {"const": "delete"},
                                "path": source_path(),
                            },
                            "required": ["kind", "path"],
                            "additionalProperties": false,
                        },
                        {
                            "type": "object",
                            "properties": {
                                "kind": {"const": "rename"},
                                "from_path": source_path(),
                                "to_path": destination_path(),
                                "edits": edits(),
                                "new_mode": mode(),
                            },
                            "required": ["kind", "from_path", "to_path"],
                            "additionalProperties": false,
                        },
                        {
                            "type": "object",
                            "properties": {
                                "kind": {"const": "mode_change"},
                                "path": source_path(),
                                "new_mode": mode(),
                            },
                            "required": ["kind", "path", "new_mode"],
                            "additionalProperties": false,
                        },
                    ],
                },
            },
        },
        "required": ["operations"],
        "additionalProperties": false,
    })
}

fn tool(name: &str, description: &str, input_schema: Value) -> ToolDefinition {
    ToolDefinition {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema,
    }
}

fn empty_object_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

fn validate_limits(limits: SealedRepositoryLimits) -> Result<(), SealedRepositoryBuildError> {
    if limits.max_file_bytes == 0
        || limits.max_file_bytes > MAX_FILE_BYTES_HARD
        || limits.max_total_bytes == 0
        || limits.max_total_bytes > MAX_TOTAL_BYTES_HARD
        || limits.max_file_bytes > limits.max_total_bytes
    {
        return Err(SealedRepositoryBuildError::InvalidLimits);
    }
    Ok(())
}

fn derived_writable_roots(files: &[SealedRepositoryFile]) -> Vec<String> {
    let mut roots = files
        .iter()
        .filter(|file| file.writable)
        .filter_map(|file| {
            file.path
                .rsplit_once('/')
                .map(|(parent, _)| parent.to_owned())
        })
        .collect::<Vec<_>>();
    roots.sort();
    roots.dedup();
    roots
}

fn validate_writable_root(root: &str) -> Result<(), SealedRepositoryBuildError> {
    if root == "." {
        return Ok(());
    }
    validate_relative_path(root)
}

fn validate_runtime_path(path: &str) -> Result<(), SealedRepositoryCallError> {
    validate_relative_path(path).map_err(|_| SealedRepositoryCallError::InvalidPath)
}

fn path_is_within_root(path: &str, root: &str) -> bool {
    root == "."
        || path == root
        || path
            .strip_prefix(root)
            .is_some_and(|remainder| remainder.starts_with('/'))
}

fn paths_conflict(left: &str, right: &str) -> bool {
    path_is_within_root(left, right) || path_is_within_root(right, left)
}

fn validate_path_tree<'a>(paths: impl Iterator<Item = &'a String>) -> Result<(), (String, String)> {
    let paths = paths.cloned().collect::<BTreeSet<_>>();
    for path in &paths {
        let mut ancestor = String::new();
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            if !ancestor.is_empty() {
                ancestor.push('/');
            }
            ancestor.push_str(component);
            if components.peek().is_some() && paths.contains(&ancestor) {
                return Err((ancestor, path.clone()));
            }
        }
    }
    Ok(())
}

fn transaction_operation_paths(operation: &SealedRepositoryTransactionOperation) -> Vec<&str> {
    match operation {
        SealedRepositoryTransactionOperation::Add { path, .. }
        | SealedRepositoryTransactionOperation::Modify { path, .. }
        | SealedRepositoryTransactionOperation::Delete { path, .. }
        | SealedRepositoryTransactionOperation::ModeChange { path, .. } => vec![path],
        SealedRepositoryTransactionOperation::Rename {
            from_path, to_path, ..
        } => vec![from_path, to_path],
    }
}

fn validate_mode(mode: u32) -> Result<(), SealedRepositoryCallError> {
    // Preserve ordinary modes produced by admitted filesystem/process tools
    // (for example 0600 under the sandbox umask), without special file types
    // or set-id/sticky bits. Model-proposed modes remain schema constrained.
    if mode & !0o777 == 0o100_000 {
        Ok(())
    } else {
        Err(SealedRepositoryCallError::InvalidMode)
    }
}

/// Apply bounded, unique, nonoverlapping edits against one original text.
/// Publication and durable preimage binding remain the caller's responsibility.
pub fn apply_text_edits(
    content: &str,
    edits: &[SealedRepositoryTextEdit],
    require_nonempty: bool,
) -> Result<String, SealedRepositoryCallError> {
    if edits.len() > MAX_TRANSACTION_EDITS || (require_nonempty && edits.is_empty()) {
        return Err(SealedRepositoryCallError::InvalidArguments);
    }
    if edits.is_empty() {
        return Ok(content.to_owned());
    }
    let mut replacements = Vec::with_capacity(edits.len());
    let mut next_len = content.len();
    for edit in edits {
        if edit.old.is_empty() {
            return Err(SealedRepositoryCallError::EmptyEdit);
        }
        let Some(start) = content.find(&edit.old) else {
            return Err(SealedRepositoryCallError::NonUniqueEdit);
        };
        if content.rfind(&edit.old) != Some(start) {
            return Err(SealedRepositoryCallError::NonUniqueEdit);
        }
        next_len = next_len
            .checked_sub(edit.old.len())
            .and_then(|value| value.checked_add(edit.new.len()))
            .ok_or(SealedRepositoryCallError::FileTooLarge)?;
        replacements.push((start, start + edit.old.len(), edit.new.as_str()));
    }
    replacements.sort_unstable_by_key(|(start, _, _)| *start);
    if replacements.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(SealedRepositoryCallError::OverlappingEdits);
    }
    let mut next = content.to_owned();
    for (start, end, replacement) in replacements.into_iter().rev() {
        next.replace_range(start..end, replacement);
    }
    Ok(next)
}

fn sliced_syntax_supported(path: &str) -> bool {
    path.rsplit('.').next().is_some_and(|extension| {
        matches!(
            extension.to_ascii_lowercase().as_str(),
            "rs" | "c"
                | "h"
                | "cc"
                | "cpp"
                | "cxx"
                | "hh"
                | "hpp"
                | "hxx"
                | "py"
                | "pyi"
                | "v"
                | "sv"
                | "svh"
                | "vhd"
                | "vhdl"
        )
    })
}

fn validate_candidate_state(
    files: &BTreeMap<String, StoredRepositoryFile>,
    modes: &BTreeMap<String, u32>,
    limits: SealedRepositoryLimits,
    maximum_files: usize,
) -> Result<(), SealedRepositoryCallError> {
    if files.is_empty() || files.len() > maximum_files || files.len() != modes.len() {
        return Err(SealedRepositoryCallError::InvalidCandidateState);
    }
    validate_path_tree(files.keys())
        .map_err(|_| SealedRepositoryCallError::TransactionPathConflict)?;
    let mut total = 0_usize;
    let mut writable = false;
    for (path, file) in files {
        validate_runtime_path(path)?;
        if &file.path != path || file.content.len() > limits.max_file_bytes {
            return Err(if file.content.len() > limits.max_file_bytes {
                SealedRepositoryCallError::FileTooLarge
            } else {
                SealedRepositoryCallError::InvalidCandidateState
            });
        }
        let mode = modes
            .get(path)
            .copied()
            .ok_or(SealedRepositoryCallError::InvalidCandidateState)?;
        validate_mode(mode)?;
        writable |= file.writable;
        total = total
            .checked_add(file.content.len())
            .ok_or(SealedRepositoryCallError::RepositoryTooLarge)?;
        if total > limits.max_total_bytes {
            return Err(SealedRepositoryCallError::RepositoryTooLarge);
        }
    }
    if !writable {
        return Err(SealedRepositoryCallError::NoWritableFiles);
    }
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<(), SealedRepositoryBuildError> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\0')
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        return Err(SealedRepositoryBuildError::InvalidPath {
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn argument_text<'a>(
    arguments: &'a Value,
    name: &'static str,
) -> Result<&'a str, SealedRepositoryCallError> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .ok_or(SealedRepositoryCallError::InvalidArguments)
}

fn total_bytes<'a>(
    mut files: impl Iterator<Item = &'a StoredRepositoryFile>,
) -> Result<usize, SealedRepositoryCallError> {
    files.try_fold(0_usize, |total, file| {
        total
            .checked_add(file.content.len())
            .ok_or(SealedRepositoryCallError::RepositoryTooLarge)
    })
}

fn snapshot_digest(
    files: &BTreeMap<String, StoredRepositoryFile>,
    modes: &BTreeMap<String, u32>,
) -> Sha256Digest {
    let mut bytes = Vec::new();
    for file in files.values() {
        append_length_prefixed(&mut bytes, file.path.as_bytes());
        match &file.content {
            RepositoryContent::Text(text) => append_length_prefixed(&mut bytes, text.as_bytes()),
            RepositoryContent::Artifact { .. } => {
                unreachable!("complete snapshots use the artifact manifest identity")
            }
        }
        bytes.push(u8::from(file.writable));
        bytes.extend_from_slice(&modes[&file.path].to_le_bytes());
    }
    Sha256Digest::hash(&bytes)
}

fn append_length_prefixed(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_le_bytes());
    output.extend_from_slice(value);
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SealedRepositoryBuildError {
    #[error("sealed repository limits are invalid")]
    InvalidLimits,
    #[error("sealed repository file count is zero or exceeds the hard limit")]
    InvalidFileCount,
    #[error("sealed repository path is not canonical: {path}")]
    InvalidPath { path: String },
    #[error("sealed repository contains a duplicate path: {path}")]
    DuplicatePath { path: String },
    #[error("sealed repository paths conflict as file and descendant: {first}, {second}")]
    PathConflict { first: String, second: String },
    #[error("sealed repository file exceeds the configured limit: {path}")]
    FileTooLarge { path: String },
    #[error("sealed repository exceeds the configured total-byte limit")]
    RepositoryTooLarge,
    #[error("sealed repository has no writable candidate file")]
    NoWritableFiles,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SealedRepositoryCallError {
    #[error("tool arguments were not in their schema-validated form")]
    InvalidArguments,
    #[error("tool referenced a path outside the admitted repository")]
    UnadmittedPath,
    #[error("tool proposed a destination outside the admitted writable roots")]
    UnadmittedDestination,
    #[error("tool proposed a non-canonical repository path")]
    InvalidPath,
    #[error("tool attempted to modify a read-only repository path")]
    ReadOnlyPath,
    #[error("edit was based on a stale candidate digest")]
    StaleCandidate,
    #[error("edit was based on a stale file mode")]
    StaleMode,
    #[error("edit old text must not be empty")]
    EmptyEdit,
    #[error("edit old text must match exactly once")]
    NonUniqueEdit,
    #[error("batch edits must not overlap")]
    OverlappingEdits,
    #[error("transaction paths conflict or depend on each other")]
    TransactionPathConflict,
    #[error("transaction destination already exists")]
    DestinationExists,
    #[error("transaction file mode is not admitted")]
    InvalidMode,
    #[error("transaction would have no effect")]
    NoEffect,
    #[error("candidate has no writable files")]
    NoWritableFiles,
    #[error("candidate repository state is internally inconsistent")]
    InvalidCandidateState,
    #[error("candidate file exceeds the configured limit")]
    FileTooLarge,
    #[error("candidate repository exceeds the configured total-byte limit")]
    RepositoryTooLarge,
    #[error("candidate verifier returned an invalid observation")]
    InvalidVerification,
    #[error("sealed repository verification history reached its hard limit")]
    VerificationHistoryFull,
    #[error("complete candidate requires the full snapshot API")]
    CompleteSnapshotRequired,
    #[error("artifact content is unavailable or failed integrity verification")]
    ArtifactUnavailable,
    #[error("binary artifact cannot be consumed by a text operation")]
    BinaryContent,
    #[error("unknown tool reached the sealed repository")]
    UnknownTool,
}

impl SealedRepositoryCallError {
    fn model_recovery(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::UnadmittedPath => Some((
                "unadmitted_path",
                "select a path returned by repository_list; no repository state changed",
            )),
            Self::UnadmittedDestination => Some((
                "unadmitted_destination",
                "select a destination beneath a writable root named by repository_transaction; no repository state changed",
            )),
            Self::InvalidPath => Some((
                "invalid_path",
                "use a canonical relative path without empty, dot, parent, absolute, or backslash components; no repository state changed",
            )),
            Self::ReadOnlyPath => Some((
                "read_only_path",
                "select a writable path returned by repository_list; no repository state changed",
            )),
            Self::StaleCandidate => Some((
                "stale_candidate",
                "inspect the current semantic path and retry; Rust will bind its active identity and no repository state changed",
            )),
            Self::StaleMode => Some((
                "stale_mode",
                "inspect the current semantic path and retry; Rust will bind its active mode and no repository state changed",
            )),
            Self::EmptyEdit => Some((
                "empty_edit",
                "provide a non-empty exact old substring; no repository state changed",
            )),
            Self::NonUniqueEdit => Some((
                "non_unique_edit",
                "read the target path and choose an old substring that occurs exactly once; no repository state changed",
            )),
            Self::OverlappingEdits => Some((
                "overlapping_edits",
                "combine or narrow overlapping replacements and retry from the same file digest; no repository state changed",
            )),
            Self::TransactionPathConflict => Some((
                "transaction_path_conflict",
                "use each independent source or destination once and do not make one operation depend on another in the same transaction; no repository state changed",
            )),
            Self::DestinationExists => Some((
                "destination_exists",
                "choose an absent admitted destination or express the intended change against the existing file; no repository state changed",
            )),
            Self::InvalidMode => Some((
                "invalid_mode",
                "use the admitted regular or executable file mode; no repository state changed",
            )),
            Self::NoEffect => Some((
                "no_effect",
                "remove unchanged operations or propose a material candidate change; no repository state changed",
            )),
            Self::NoWritableFiles => Some((
                "no_writable_files",
                "retain or add at least one writable candidate file; no repository state changed",
            )),
            Self::FileTooLarge => Some((
                "file_too_large",
                "reduce the proposed file content below the admitted limit; no repository state changed",
            )),
            Self::RepositoryTooLarge => Some((
                "repository_too_large",
                "reduce the proposed content so the admitted repository remains within its total-byte limit; no repository state changed",
            )),
            Self::BinaryContent => Some((
                "binary_content",
                "use an artifact-aware operation for this file; no repository state changed",
            )),
            Self::CompleteSnapshotRequired
            | Self::ArtifactUnavailable
            | Self::InvalidArguments
            | Self::InvalidCandidateState
            | Self::InvalidVerification
            | Self::VerificationHistoryFull
            | Self::UnknownTool => None,
        }
    }
}

#[derive(Debug, Error)]
pub enum SealedRepositoryExecutionError<E>
where
    E: std::error::Error + 'static,
{
    #[error("sealed repository call failed: {0}")]
    Call(#[from] SealedRepositoryCallError),
    #[error("candidate verifier infrastructure failed: {0}")]
    Verifier(#[source] E),
    #[error("complete snapshot verifier failed: {0}")]
    SnapshotVerifier(#[source] crate::SnapshotVerificationError<E>),
}
