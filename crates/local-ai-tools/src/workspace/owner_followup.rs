use local_ai_core::{
    ConversationId, DispositionId, GoalId, IdempotencyKey, InboxEntryId, MessageId, OwnerId,
    PlanId, ProfileId, ProjectId, Sha256Digest, TaskId,
};
use local_ai_memory::{
    ContextScope, Disposition, DispositionKind, MemoryStore, MemoryStoreError, MessageRole,
    NewMessage, TimeContextInput, build_time_context,
};
use local_ai_store::{EvidenceError, EvidenceReceipt, EvidenceStore};
#[cfg(target_os="linux")]
use rustix::fs::{Mode, OFlags, open};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};
#[cfg(target_os="linux")]
use std::os::unix::fs::{DirBuilderExt as _,MetadataExt as _,OpenOptionsExt as _};
use thiserror::Error;

const OWNER_FOLLOWUP_VERSION: u16 = 1;
const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FOLLOWUPS: usize = 100_000;

/// One genuine owner-authored message added beneath an existing durable task.
/// The caller supplies semantic text and one idempotency key; controller
/// message/inbox identities and branch ancestry are derived internally.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFollowupRequest {
    pub idempotency_key: IdempotencyKey,
    pub task_id: TaskId,
    pub owner_prompt: String,
    pub owner_iana_zone: String,
    pub session_started_at_ms: i64,
    pub prompt_occurred_at_ms: i64,
    pub received_at_ms: i64,
}

impl OwnerFollowupRequest {
    /// Validate an ingress message before it can interrupt an active worker.
    /// This is the same contract enforced by durable publication.
    pub fn validate(&self) -> Result<(), OwnerFollowupError> {
        validate_request(self)
    }
}

/// Immutable controller binding for a follow-up message. Capturing the current
/// goal/plan does not amend either one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFollowup {
    pub version: u16,
    pub owner_id: OwnerId,
    pub request: OwnerFollowupRequest,
    pub request_sha256: Sha256Digest,
    pub message_id: MessageId,
    pub inbox_entry_id: InboxEntryId,
    pub parent_message_id: MessageId,
    pub previous_owner_interaction_at_ms: i64,
    pub conversation_id: ConversationId,
    pub branch_id: local_ai_core::BranchId,
    pub profile_id: Option<ProfileId>,
    pub project_id: Option<ProjectId>,
    pub goal_id: GoalId,
    pub goal_integrity_sha256: Sha256Digest,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFollowupReceipt {
    pub followup: OwnerFollowup,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bytes: u64,
}

/// Non-mutating semantic classification of a follow-up owner turn.
/// `ProposeGoalRevision` records that a new explicitly approved revision is
/// needed; it does not replace the goal or plan.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerFollowupDispositionKind {
    AnswerOnly,
    Control,
    RetainLater,
    ProposeGoalRevision,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFollowupClassificationRequest {
    pub idempotency_key: IdempotencyKey,
    pub expected_followup_evidence_sha256: Sha256Digest,
    pub kind: OwnerFollowupDispositionKind,
    pub rationale: String,
    pub classified_at_ms: i64,
}

/// Immutable classification published before its memory disposition is
/// committed, so restart replay cannot mint replacement authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFollowupClassification {
    pub version: u16,
    pub owner_id: OwnerId,
    pub request: OwnerFollowupClassificationRequest,
    pub request_sha256: Sha256Digest,
    pub disposition: Disposition,
    pub disposition_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFollowupClassificationReceipt {
    pub classification: OwnerFollowupClassification,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFollowupIntegrity {
    pub followups: usize,
    pub pending: usize,
    pub answered: usize,
    pub controls: usize,
    pub retained_later: usize,
    pub revision_proposals: usize,
}

#[derive(Default)]
struct FollowupPaths {
    followups: Vec<PathBuf>,
    followup_staging: Vec<PathBuf>,
    classifications: Vec<PathBuf>,
    classification_staging: Vec<PathBuf>,
}

pub struct OwnerFollowupManager {
    root: PathBuf,
}

impl OwnerFollowupManager {
    /// Open one private follow-up journal.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, OwnerFollowupError> {
        let root = root.as_ref();
        if !root.is_absolute() || root == Path::new("/") {
            return Err(OwnerFollowupError::InvalidProfile);
        }
        create_private_directory(root)?;
        let root = root.canonicalize()?;
        validate_private_directory(&root)?;
        Ok(Self { root })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Retain a real new owner message on the active task's current branch.
    /// Publication precedes memory mutation and exact replay reuses every
    /// controller-generated identity.
    pub fn ingest(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
        request: &OwnerFollowupRequest,
    ) -> Result<OwnerFollowupReceipt, OwnerFollowupError> {
        validate_request(request)?;
        let path = self.followup_path(request.idempotency_key);
        if path_entry_exists(&path)? {
            let followup: OwnerFollowup = read_record(&path)?;
            validate_followup(&followup, owner_id)?;
            if followup.request != *request {
                return Err(OwnerFollowupError::IdempotencyConflict);
            }
            let retained = verify_json_evidence(evidence, &followup)?;
            replay_followup(memory, &followup)?;
            return Ok(followup_receipt(followup, &retained));
        }
        if path_entry_exists(&self.followup_staging_path(request.idempotency_key))? {
            return Err(OwnerFollowupError::IncompletePublication);
        }
        let active = memory.active_goal_plan(request.task_id)?;
        if active.goal.owner_id != owner_id {
            return Err(OwnerFollowupError::OwnerMismatch);
        }
        let source = memory.message(active.goal.source_message_id)?;
        let parent = memory.latest_message(active.goal.conversation_id, source.branch_id)?;
        let previous_owner = memory.latest_owner_message(active.goal.conversation_id)?;
        // An owner message can arrive during background inference and be
        // admitted after the assistant response, at the next safe boundary.
        // Preserve its real event time; prior owner messages determine
        // owner-input chronology, independently of assistant completion time.
        if request.prompt_occurred_at_ms < previous_owner.occurred_at_ms {
            return Err(OwnerFollowupError::InvalidRequest);
        }
        build_time_context(&TimeContextInput {
            observed_utc_ms: request.prompt_occurred_at_ms,
            owner_iana_zone: request.owner_iana_zone.clone(),
            session_started_at_ms: request.session_started_at_ms,
            previous_owner_interaction_at_ms: Some(previous_owner.occurred_at_ms),
        })
        .map_err(|_| OwnerFollowupError::InvalidRequest)?;
        let mut followup = OwnerFollowup {
            version: OWNER_FOLLOWUP_VERSION,
            owner_id,
            request: request.clone(),
            request_sha256: digest_json(request)?,
            message_id: MessageId::new(),
            inbox_entry_id: InboxEntryId::new(),
            parent_message_id: parent.message_id,
            previous_owner_interaction_at_ms: previous_owner.occurred_at_ms,
            conversation_id: active.goal.conversation_id,
            branch_id: source.branch_id,
            profile_id: active.goal.profile_id,
            project_id: active.goal.project_id,
            goal_id: active.goal.goal_id,
            goal_integrity_sha256: active.goal.integrity_sha256,
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            plan_integrity_sha256: active.plan.integrity_sha256,
            integrity_sha256: zero_digest(),
        };
        followup.integrity_sha256 = followup_digest(&followup)?;
        let retained = evidence.put_bytes(&serde_json::to_vec(&followup)?)?;
        write_record(
            &self.root,
            &self.followup_staging_path(request.idempotency_key),
            &path,
            &followup,
        )?;
        replay_followup(memory, &followup)?;
        Ok(followup_receipt(followup, &retained))
    }

    /// Return the exact next FIFO owner follow-up while it remains
    /// unclassified. This is the only follow-up eligible for foreground model
    /// assembly.
    pub fn pending(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
        idempotency_key: IdempotencyKey,
        expected_evidence_sha256: Sha256Digest,
    ) -> Result<OwnerFollowup, OwnerFollowupError> {
        let followup = self.load_followup(idempotency_key, evidence, owner_id)?;
        let retained = verify_json_evidence(evidence, &followup)?;
        if retained.sha256 != expected_evidence_sha256
            || path_entry_exists(&self.classification_path(idempotency_key))?
            || path_entry_exists(&self.classification_staging_path(idempotency_key))?
        {
            return Err(OwnerFollowupError::NotPending);
        }
        verify_followup_memory(memory, &followup)?;
        require_fifo_pending(memory, &followup)?;
        Ok(followup)
    }

    /// Classify the exact current follow-up without changing the durable goal.
    /// A revision classification records only the need for a separately
    /// proposed and owner-approved revision.
    pub fn classify(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
        request: &OwnerFollowupClassificationRequest,
    ) -> Result<OwnerFollowupClassificationReceipt, OwnerFollowupError> {
        validate_classification_request(request)?;
        let path = self.classification_path(request.idempotency_key);
        if path_entry_exists(&path)? {
            let followup = self.load_followup(request.idempotency_key, evidence, owner_id)?;
            let classification: OwnerFollowupClassification = read_record(&path)?;
            validate_classification(&classification, &followup, owner_id)?;
            if classification.request != *request {
                return Err(OwnerFollowupError::ClassificationConflict);
            }
            let retained = verify_json_evidence(evidence, &classification)?;
            replay_classification(memory, &followup, &classification)?;
            return Ok(OwnerFollowupClassificationReceipt {
                classification,
                evidence_sha256: retained.sha256,
                evidence_bytes: retained.bytes,
            });
        }
        let followup = self.pending(
            memory,
            evidence,
            owner_id,
            request.idempotency_key,
            request.expected_followup_evidence_sha256,
        )?;
        if request.classified_at_ms < followup.request.prompt_occurred_at_ms {
            return Err(OwnerFollowupError::InvalidRequest);
        }
        if matches!(
            request.kind,
            OwnerFollowupDispositionKind::Control
                | OwnerFollowupDispositionKind::ProposeGoalRevision
        ) {
            require_current_plan(memory, &followup)?;
        }
        if path_entry_exists(&self.classification_staging_path(request.idempotency_key))? {
            return Err(OwnerFollowupError::IncompletePublication);
        }
        let classification = new_classification(owner_id, &followup, request)?;
        let retained = evidence.put_bytes(&serde_json::to_vec(&classification)?)?;
        if retained.sha256 != Sha256Digest::hash(&serde_json::to_vec(&classification)?) {
            return Err(OwnerFollowupError::EvidenceMismatch);
        }
        write_record(
            &self.root,
            &self.classification_staging_path(request.idempotency_key),
            &path,
            &classification,
        )?;
        let classification: OwnerFollowupClassification = read_record(&path)?;
        let retained = verify_json_evidence(evidence, &classification)?;
        replay_classification(memory, &followup, &classification)?;
        Ok(OwnerFollowupClassificationReceipt {
            classification,
            evidence_sha256: retained.sha256,
            evidence_bytes: retained.bytes,
        })
    }

    /// Load one exact, already-classified revision request as a
    /// non-authorizing source for a separately owner-approved plan proposal.
    ///
    /// The source retains the exact goal/plan identity it named when it was
    /// classified. This method does not require that revision to remain the
    /// current head, create a proposal, approve a revision, or change memory.
    pub fn revision_proposal_source(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
        idempotency_key: IdempotencyKey,
        expected_followup_evidence_sha256: Sha256Digest,
        expected_classification_evidence_sha256: Sha256Digest,
    ) -> Result<(OwnerFollowup, OwnerFollowupClassification), OwnerFollowupError> {
        let followup = self.load_followup(idempotency_key, evidence, owner_id)?;
        let followup_evidence = verify_json_evidence(evidence, &followup)?;
        if followup_evidence.sha256 != expected_followup_evidence_sha256 {
            return Err(OwnerFollowupError::EvidenceMismatch);
        }
        let classification: OwnerFollowupClassification =
            read_record(&self.classification_path(idempotency_key))?;
        validate_classification(&classification, &followup, owner_id)?;
        let classification_evidence = verify_json_evidence(evidence, &classification)?;
        if classification_evidence.sha256 != expected_classification_evidence_sha256
            || classification.request.kind != OwnerFollowupDispositionKind::ProposeGoalRevision
        {
            return Err(OwnerFollowupError::NotRevisionProposal);
        }
        verify_followup_memory(memory, &followup)?;
        verify_classification_memory(memory, &followup, &classification)?;
        Ok((followup, classification))
    }

    /// Recover valid staged files, replay missing memory effects, and verify
    /// all retained follow-ups and classifications.
    pub fn reconcile_all(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<OwnerFollowupIntegrity, OwnerFollowupError> {
        self.recover_staging(evidence, owner_id)?;
        let (mut followups, mut classifications) = self.load_all(evidence, owner_id)?;
        followups
            .sort_by_key(|followup| (followup.request.prompt_occurred_at_ms, followup.message_id));
        for followup in &followups {
            replay_followup(memory, followup)?;
        }
        classifications.sort_by_key(|classification| {
            (
                classification.request.classified_at_ms,
                classification.disposition.disposition_id,
            )
        });
        let by_key = followups
            .iter()
            .map(|followup| (followup.request.idempotency_key, followup))
            .collect::<BTreeMap<_, _>>();
        for classification in &classifications {
            let followup = by_key
                .get(&classification.request.idempotency_key)
                .ok_or(OwnerFollowupError::InvalidRecord)?;
            replay_classification(memory, followup, classification)?;
        }
        self.verify_all(memory, evidence, owner_id)
    }

    /// Verify the journal, evidence, immutable messages, FIFO pending state,
    /// and committed dispositions without changing them.
    pub fn verify_all(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<OwnerFollowupIntegrity, OwnerFollowupError> {
        let (followups, classifications) = self.load_all(evidence, owner_id)?;
        let by_key = classifications
            .iter()
            .map(|classification| (classification.request.idempotency_key, classification))
            .collect::<BTreeMap<_, _>>();
        let mut integrity = OwnerFollowupIntegrity {
            followups: followups.len(),
            pending: 0,
            answered: 0,
            controls: 0,
            retained_later: 0,
            revision_proposals: 0,
        };
        for followup in &followups {
            verify_followup_memory(memory, followup)?;
            match by_key.get(&followup.request.idempotency_key) {
                None => {
                    if memory
                        .disposition_for(followup.inbox_entry_id, &followup_scope(followup))?
                        .is_some()
                    {
                        return Err(OwnerFollowupError::MemoryMismatch);
                    }
                    integrity.pending = integrity.pending.saturating_add(1);
                }
                Some(classification) => {
                    verify_classification_memory(memory, followup, classification)?;
                    match classification.request.kind {
                        OwnerFollowupDispositionKind::AnswerOnly => {
                            integrity.answered = integrity.answered.saturating_add(1);
                        }
                        OwnerFollowupDispositionKind::Control => {
                            integrity.controls = integrity.controls.saturating_add(1);
                        }
                        OwnerFollowupDispositionKind::RetainLater => {
                            integrity.retained_later = integrity.retained_later.saturating_add(1);
                        }
                        OwnerFollowupDispositionKind::ProposeGoalRevision => {
                            integrity.revision_proposals =
                                integrity.revision_proposals.saturating_add(1);
                        }
                    }
                }
            }
        }
        if classifications.len() != by_key.len()
            || classifications.iter().any(|classification| {
                !followups.iter().any(|followup| {
                    followup.request.idempotency_key == classification.request.idempotency_key
                })
            })
        {
            return Err(OwnerFollowupError::InvalidRecord);
        }
        Ok(integrity)
    }

    fn recover_staging(
        &self,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<(), OwnerFollowupError> {
        let paths = self.scan_paths()?;
        for path in paths.followup_staging {
            let followup: OwnerFollowup = read_record(&path)?;
            validate_followup(&followup, owner_id)?;
            verify_json_evidence(evidence, &followup)?;
            let destination = self.followup_path(followup.request.idempotency_key);
            if path != self.followup_staging_path(followup.request.idempotency_key)
                || path_entry_exists(&destination)?
            {
                return Err(OwnerFollowupError::IncompletePublication);
            }
            fs::rename(path, destination)?;
            sync_directory(&self.root)?;
        }
        let paths = self.scan_paths()?;
        for path in paths.classification_staging {
            let classification: OwnerFollowupClassification = read_record(&path)?;
            let followup =
                self.load_followup(classification.request.idempotency_key, evidence, owner_id)?;
            validate_classification(&classification, &followup, owner_id)?;
            verify_json_evidence(evidence, &classification)?;
            let destination = self.classification_path(classification.request.idempotency_key);
            if path != self.classification_staging_path(classification.request.idempotency_key)
                || path_entry_exists(&destination)?
            {
                return Err(OwnerFollowupError::IncompletePublication);
            }
            fs::rename(path, destination)?;
            sync_directory(&self.root)?;
        }
        Ok(())
    }

    fn load_all(
        &self,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<(Vec<OwnerFollowup>, Vec<OwnerFollowupClassification>), OwnerFollowupError> {
        let paths = self.scan_paths()?;
        if !paths.followup_staging.is_empty() || !paths.classification_staging.is_empty() {
            return Err(OwnerFollowupError::IncompletePublication);
        }
        let mut followups = Vec::with_capacity(paths.followups.len());
        for path in paths.followups {
            let followup: OwnerFollowup = read_record(&path)?;
            validate_followup(&followup, owner_id)?;
            verify_json_evidence(evidence, &followup)?;
            if path != self.followup_path(followup.request.idempotency_key) {
                return Err(OwnerFollowupError::InvalidRecord);
            }
            followups.push(followup);
        }
        let by_key = followups
            .iter()
            .map(|followup| (followup.request.idempotency_key, followup))
            .collect::<BTreeMap<_, _>>();
        if by_key.len() != followups.len() {
            return Err(OwnerFollowupError::InvalidRecord);
        }
        let mut classifications = Vec::with_capacity(paths.classifications.len());
        for path in paths.classifications {
            let classification: OwnerFollowupClassification = read_record(&path)?;
            let followup = by_key
                .get(&classification.request.idempotency_key)
                .ok_or(OwnerFollowupError::InvalidRecord)?;
            validate_classification(&classification, followup, owner_id)?;
            verify_json_evidence(evidence, &classification)?;
            if path != self.classification_path(classification.request.idempotency_key) {
                return Err(OwnerFollowupError::InvalidRecord);
            }
            classifications.push(classification);
        }
        Ok((followups, classifications))
    }

    fn load_followup(
        &self,
        idempotency_key: IdempotencyKey,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<OwnerFollowup, OwnerFollowupError> {
        let followup: OwnerFollowup = read_record(&self.followup_path(idempotency_key))?;
        validate_followup(&followup, owner_id)?;
        verify_json_evidence(evidence, &followup)?;
        if followup.request.idempotency_key != idempotency_key {
            return Err(OwnerFollowupError::FollowupMismatch);
        }
        Ok(followup)
    }

    fn scan_paths(&self) -> Result<FollowupPaths, OwnerFollowupError> {
        let mut paths = FollowupPaths::default();
        let mut count = 0_usize;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            count = count.saturating_add(1);
            if count > MAX_FOLLOWUPS.saturating_mul(4) {
                return Err(OwnerFollowupError::LimitExceeded);
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| OwnerFollowupError::InvalidRecord)?;
            let path = entry.path();
            if name.starts_with("followup-") && name.strip_suffix(".json").is_some() {
                paths.followups.push(path);
            } else if name.starts_with(".followup-") && name.strip_suffix(".json.staging").is_some()
            {
                paths.followup_staging.push(path);
            } else if name.starts_with("classification-") && name.strip_suffix(".json").is_some() {
                paths.classifications.push(path);
            } else if name.starts_with(".classification-")
                && name.strip_suffix(".json.staging").is_some()
            {
                paths.classification_staging.push(path);
            } else {
                return Err(OwnerFollowupError::InvalidRecord);
            }
        }
        paths.followups.sort();
        paths.followup_staging.sort();
        paths.classifications.sort();
        paths.classification_staging.sort();
        Ok(paths)
    }

    fn followup_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!("followup-{key}.json"))
    }

    fn followup_staging_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!(".followup-{key}.json.staging"))
    }

    fn classification_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!("classification-{key}.json"))
    }

    fn classification_staging_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root
            .join(format!(".classification-{key}.json.staging"))
    }
}

fn replay_followup(
    memory: &mut MemoryStore,
    followup: &OwnerFollowup,
) -> Result<(), OwnerFollowupError> {
    let goal = memory.durable_goal(followup.goal_id)?;
    let plan = memory.durable_plan_revision(followup.plan_id, followup.plan_revision)?;
    if goal.task_id != followup.request.task_id
        || goal.owner_id != followup.owner_id
        || goal.integrity_sha256 != followup.goal_integrity_sha256
        || goal.conversation_id != followup.conversation_id
        || goal.profile_id != followup.profile_id
        || goal.project_id != followup.project_id
        || plan.goal_id != followup.goal_id
        || plan.integrity_sha256 != followup.plan_integrity_sha256
    {
        return Err(OwnerFollowupError::StaleTask);
    }
    memory.enqueue_owner_message(
        &NewMessage {
            message_id: followup.message_id,
            conversation_id: followup.conversation_id,
            branch_id: followup.branch_id,
            role: MessageRole::Owner,
            content: followup.request.owner_prompt.clone(),
            occurred_at_ms: followup.request.prompt_occurred_at_ms,
            parent_message_id: Some(followup.parent_message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        },
        followup.inbox_entry_id,
        &followup.request.owner_iana_zone,
        followup.request.session_started_at_ms,
    )?;
    Ok(())
}

fn verify_followup_memory(
    memory: &MemoryStore,
    followup: &OwnerFollowup,
) -> Result<(), OwnerFollowupError> {
    let message = memory.message(followup.message_id)?;
    let time = memory.time_context(followup.message_id)?;
    let goal = memory.durable_goal(followup.goal_id)?;
    let plan = memory.durable_plan_revision(followup.plan_id, followup.plan_revision)?;
    if message.conversation_id != followup.conversation_id
        || message.branch_id != followup.branch_id
        || message.role != MessageRole::Owner
        || message.content != followup.request.owner_prompt
        || message.occurred_at_ms != followup.request.prompt_occurred_at_ms
        || message.parent_message_id != Some(followup.parent_message_id)
        || message.retry_of_message_id.is_some()
        || message.edit_of_message_id.is_some()
        || time.observed_utc_ms != followup.request.prompt_occurred_at_ms
        || time.owner_iana_zone != followup.request.owner_iana_zone
        || time.session_started_at_ms != followup.request.session_started_at_ms
        || time.previous_owner_interaction_at_ms != Some(followup.previous_owner_interaction_at_ms)
        || goal.task_id != followup.request.task_id
        || goal.owner_id != followup.owner_id
        || goal.integrity_sha256 != followup.goal_integrity_sha256
        || goal.conversation_id != followup.conversation_id
        || goal.profile_id != followup.profile_id
        || goal.project_id != followup.project_id
        || plan.goal_id != followup.goal_id
        || plan.integrity_sha256 != followup.plan_integrity_sha256
    {
        return Err(OwnerFollowupError::MemoryMismatch);
    }
    Ok(())
}

fn require_fifo_pending(
    memory: &MemoryStore,
    followup: &OwnerFollowup,
) -> Result<(), OwnerFollowupError> {
    let pending = memory.pending_inbox(&followup_scope(followup), 1)?;
    if pending.first().map(|entry| entry.inbox_entry_id) != Some(followup.inbox_entry_id) {
        return Err(OwnerFollowupError::NotPending);
    }
    Ok(())
}

fn require_current_plan(
    memory: &MemoryStore,
    followup: &OwnerFollowup,
) -> Result<(), OwnerFollowupError> {
    let active = memory.active_goal_plan(followup.request.task_id)?;
    if active.goal.goal_id != followup.goal_id
        || active.goal.integrity_sha256 != followup.goal_integrity_sha256
        || active.plan.plan_id != followup.plan_id
        || active.plan.revision != followup.plan_revision
        || active.plan.integrity_sha256 != followup.plan_integrity_sha256
    {
        return Err(OwnerFollowupError::StaleTask);
    }
    Ok(())
}

fn replay_classification(
    memory: &mut MemoryStore,
    followup: &OwnerFollowup,
    classification: &OwnerFollowupClassification,
) -> Result<(), OwnerFollowupError> {
    validate_classification(classification, followup, followup.owner_id)?;
    match memory.disposition_for(followup.inbox_entry_id, &followup_scope(followup))? {
        Some(stored) if stored == classification.disposition => {}
        Some(_) => return Err(OwnerFollowupError::MemoryMismatch),
        None => {
            if matches!(
                classification.request.kind,
                OwnerFollowupDispositionKind::Control
                    | OwnerFollowupDispositionKind::ProposeGoalRevision
            ) {
                require_current_plan(memory, followup)?;
            }
            memory.commit_disposition(&classification.disposition, &followup_scope(followup))?;
        }
    }
    Ok(())
}

fn verify_classification_memory(
    memory: &MemoryStore,
    followup: &OwnerFollowup,
    classification: &OwnerFollowupClassification,
) -> Result<(), OwnerFollowupError> {
    let stored = memory
        .disposition_for(followup.inbox_entry_id, &followup_scope(followup))?
        .ok_or(OwnerFollowupError::MemoryMismatch)?;
    if stored != classification.disposition
        || digest_json(&stored)? != classification.disposition_sha256
    {
        return Err(OwnerFollowupError::MemoryMismatch);
    }
    Ok(())
}

fn new_classification(
    owner_id: OwnerId,
    followup: &OwnerFollowup,
    request: &OwnerFollowupClassificationRequest,
) -> Result<OwnerFollowupClassification, OwnerFollowupError> {
    let disposition = classification_disposition(followup, request, DispositionId::new());
    let mut classification = OwnerFollowupClassification {
        version: OWNER_FOLLOWUP_VERSION,
        owner_id,
        request: request.clone(),
        request_sha256: digest_json(request)?,
        disposition_sha256: digest_json(&disposition)?,
        disposition,
        integrity_sha256: zero_digest(),
    };
    classification.integrity_sha256 = classification_digest(&classification)?;
    Ok(classification)
}

fn classification_disposition(
    followup: &OwnerFollowup,
    request: &OwnerFollowupClassificationRequest,
    disposition_id: DispositionId,
) -> Disposition {
    let (kind, goal_id, plan_id, plan_revision) = match request.kind {
        OwnerFollowupDispositionKind::AnswerOnly => (DispositionKind::AnswerOnly, None, None, None),
        OwnerFollowupDispositionKind::RetainLater => {
            (DispositionKind::RetainLater, None, None, None)
        }
        OwnerFollowupDispositionKind::Control
        | OwnerFollowupDispositionKind::ProposeGoalRevision => (
            DispositionKind::Control,
            Some(followup.goal_id),
            Some(followup.plan_id),
            Some(followup.plan_revision),
        ),
    };
    Disposition {
        disposition_id,
        inbox_entry_id: followup.inbox_entry_id,
        kind,
        goal_id,
        plan_id,
        plan_revision,
        occurred_at_ms: request.classified_at_ms,
        rationale: request.rationale.clone(),
    }
}

fn validate_request(request: &OwnerFollowupRequest) -> Result<(), OwnerFollowupError> {
    if !request.idempotency_key.is_v7()
        || !request.task_id.is_v7()
        || request.owner_prompt.is_empty()
        || request.owner_prompt.len() > 1024 * 1024
        || request.owner_prompt.contains('\0')
        || request.owner_iana_zone.is_empty()
        || request.owner_iana_zone.len() > 255
        || request.session_started_at_ms < 0
        || request.prompt_occurred_at_ms < request.session_started_at_ms
        || request.received_at_ms < request.prompt_occurred_at_ms
    {
        return Err(OwnerFollowupError::InvalidRequest);
    }
    build_time_context(&TimeContextInput {
        observed_utc_ms: request.prompt_occurred_at_ms,
        owner_iana_zone: request.owner_iana_zone.clone(),
        session_started_at_ms: request.session_started_at_ms,
        previous_owner_interaction_at_ms: None,
    })
    .map_err(|_| OwnerFollowupError::InvalidRequest)?;
    Ok(())
}

fn validate_classification_request(
    request: &OwnerFollowupClassificationRequest,
) -> Result<(), OwnerFollowupError> {
    if !request.idempotency_key.is_v7()
        || request.expected_followup_evidence_sha256 == zero_digest()
        || request.rationale.trim().is_empty()
        || request.rationale.len() > 8192
        || request.rationale.contains('\0')
        || request.classified_at_ms < 0
    {
        return Err(OwnerFollowupError::InvalidRequest);
    }
    Ok(())
}

fn validate_followup(
    followup: &OwnerFollowup,
    owner_id: OwnerId,
) -> Result<(), OwnerFollowupError> {
    validate_request(&followup.request)?;
    if followup.version != OWNER_FOLLOWUP_VERSION
        || followup.owner_id != owner_id
        || followup.request_sha256 != digest_json(&followup.request)?
        || !followup.message_id.is_v7()
        || !followup.inbox_entry_id.is_v7()
        || !followup.parent_message_id.is_v7()
        || followup.previous_owner_interaction_at_ms < 0
        || followup.previous_owner_interaction_at_ms > followup.request.prompt_occurred_at_ms
        || !followup.conversation_id.is_v7()
        || !followup.branch_id.is_v7()
        || followup.profile_id.is_none_or(|id| !id.is_v7())
        || followup.project_id.is_some_and(|id| !id.is_v7())
        || !followup.goal_id.is_v7()
        || followup.goal_integrity_sha256 == zero_digest()
        || !followup.plan_id.is_v7()
        || followup.plan_revision == 0
        || followup.plan_integrity_sha256 == zero_digest()
        || followup.integrity_sha256 != followup_digest(followup)?
    {
        return Err(OwnerFollowupError::InvalidRecord);
    }
    Ok(())
}

fn validate_classification(
    classification: &OwnerFollowupClassification,
    followup: &OwnerFollowup,
    owner_id: OwnerId,
) -> Result<(), OwnerFollowupError> {
    validate_classification_request(&classification.request)?;
    let expected = new_classification_shape(followup, classification);
    if classification.version != OWNER_FOLLOWUP_VERSION
        || classification.owner_id != owner_id
        || classification.owner_id != followup.owner_id
        || classification.request.idempotency_key != followup.request.idempotency_key
        || classification.request.expected_followup_evidence_sha256 != digest_json(followup)?
        || classification.request.classified_at_ms < followup.request.prompt_occurred_at_ms
        || classification.request_sha256 != digest_json(&classification.request)?
        || classification.disposition != expected
        || classification.disposition_sha256 != digest_json(&classification.disposition)?
        || classification.integrity_sha256 != classification_digest(classification)?
    {
        return Err(OwnerFollowupError::InvalidRecord);
    }
    Ok(())
}

fn new_classification_shape(
    followup: &OwnerFollowup,
    classification: &OwnerFollowupClassification,
) -> Disposition {
    classification_disposition(
        followup,
        &classification.request,
        classification.disposition.disposition_id,
    )
}

fn followup_scope(followup: &OwnerFollowup) -> ContextScope {
    ContextScope {
        owner_id: followup.owner_id,
        profile_id: followup.profile_id,
        project_id: followup.project_id,
        conversation_id: Some(followup.conversation_id),
    }
}

fn followup_receipt(followup: OwnerFollowup, evidence: &EvidenceReceipt) -> OwnerFollowupReceipt {
    OwnerFollowupReceipt {
        followup,
        evidence_sha256: evidence.sha256,
        evidence_bytes: evidence.bytes,
    }
}

fn followup_digest(followup: &OwnerFollowup) -> Result<Sha256Digest, OwnerFollowupError> {
    let mut unsigned = followup.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn classification_digest(
    classification: &OwnerFollowupClassification,
) -> Result<Sha256Digest, OwnerFollowupError> {
    let mut unsigned = classification.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, OwnerFollowupError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

fn verify_json_evidence(
    evidence: &EvidenceStore,
    value: &impl Serialize,
) -> Result<EvidenceReceipt, OwnerFollowupError> {
    let bytes = serde_json::to_vec(value)?;
    let digest = Sha256Digest::hash(&bytes);
    let retained = evidence.verify(digest)?;
    let observed = evidence.read_verified(digest, retained.bytes, MAX_RECORD_BYTES)?;
    if observed != bytes {
        return Err(OwnerFollowupError::EvidenceMismatch);
    }
    Ok(retained)
}

#[cfg(target_os="linux")]
fn write_record(
    root: &Path,
    staging: &Path,
    destination: &Path,
    value: &impl Serialize,
) -> Result<(), OwnerFollowupError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OwnerFollowupError::LimitExceeded);
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(staging)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    validate_private_file(staging)?;
    fs::rename(staging, destination)?;
    sync_directory(root)?;
    Ok(())
}

#[cfg(target_os="linux")]
fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T, OwnerFollowupError> {
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.len() > MAX_RECORD_BYTES
    {
        return Err(OwnerFollowupError::UnsafeStateObject);
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OwnerFollowupError::LimitExceeded);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(target_os="linux")]
fn create_private_directory(path: &Path) -> Result<(), OwnerFollowupError> {
    match fs::symlink_metadata(path) {
        Ok(_) => validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            sync_directory(path.parent().ok_or(OwnerFollowupError::UnsafeStateObject)?)?;
            validate_private_directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os="linux")]
fn validate_private_directory(path: &Path) -> Result<(), OwnerFollowupError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(OwnerFollowupError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn validate_private_file(path: &Path) -> Result<(), OwnerFollowupError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(OwnerFollowupError::UnsafeStateObject);
    }
    Ok(())
}

fn path_entry_exists(path: &Path) -> Result<bool, OwnerFollowupError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os="linux")]
fn sync_directory(path: &Path) -> Result<(), OwnerFollowupError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum OwnerFollowupError {
    #[error("owner follow-up profile is invalid")]
    InvalidProfile,
    #[error("owner follow-up request is invalid")]
    InvalidRequest,
    #[error("owner follow-up belongs to a different owner")]
    OwnerMismatch,
    #[error("owner follow-up idempotency key was reused for different content")]
    IdempotencyConflict,
    #[error("owner follow-up classification differs from its immutable prior decision")]
    ClassificationConflict,
    #[error("owner follow-up evidence does not match")]
    FollowupMismatch,
    #[error("owner follow-up is not the next unclassified FIFO message")]
    NotPending,
    #[error("owner follow-up is not an exact current revision proposal")]
    NotRevisionProposal,
    #[error("owner follow-up publication is incomplete")]
    IncompletePublication,
    #[error("owner follow-up record is invalid")]
    InvalidRecord,
    #[error("owner follow-up evidence bytes do not match")]
    EvidenceMismatch,
    #[error("owner follow-up memory projection does not match")]
    MemoryMismatch,
    #[error("owner follow-up no longer matches the current goal and plan")]
    StaleTask,
    #[error("owner follow-up exceeded its hard bound")]
    LimitExceeded,
    #[error("owner follow-up contains an unsafe state object")]
    UnsafeStateObject,
    #[error(transparent)]
    Memory(#[from] MemoryStoreError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod ingress_tests {
    use super::*;
    #[test]
    fn retained_general_scope_allows_no_project_but_keeps_profile_and_present_id_checks() {
        let request = OwnerFollowupRequest {
            idempotency_key: IdempotencyKey::new(), task_id: TaskId::new(),
            owner_prompt: "Continue the same General task".into(),
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: 1_800_000_000_000,
            prompt_occurred_at_ms: 1_800_000_000_003,
            received_at_ms: 1_800_000_000_003,
        };
        let owner_id=OwnerId::new();
        let mut followup=OwnerFollowup {
            version: OWNER_FOLLOWUP_VERSION, owner_id,
            request_sha256:digest_json(&request).unwrap(),request,
            message_id:MessageId::new(),inbox_entry_id:InboxEntryId::new(),
            parent_message_id:MessageId::new(),previous_owner_interaction_at_ms:1_800_000_000_001,
            conversation_id:ConversationId::new(),branch_id:local_ai_core::BranchId::new(),
            profile_id:Some(ProfileId::new()),project_id:None,
            goal_id:GoalId::new(),goal_integrity_sha256:Sha256Digest::hash(b"goal"),
            plan_id:PlanId::new(),plan_revision:1,plan_integrity_sha256:Sha256Digest::hash(b"plan"),
            integrity_sha256:zero_digest(),
        };
        followup.integrity_sha256=followup_digest(&followup).unwrap();
        validate_followup(&followup,owner_id).unwrap();
        followup.project_id=Some(ProjectId::new());
        followup.integrity_sha256=followup_digest(&followup).unwrap();
        validate_followup(&followup,owner_id).unwrap();
        followup.project_id=Some(ProjectId::from_uuid(uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap()));
        followup.integrity_sha256=followup_digest(&followup).unwrap();
        assert!(matches!(validate_followup(&followup,owner_id),Err(OwnerFollowupError::InvalidRecord)));
        followup.project_id=None;followup.profile_id=None;
        followup.integrity_sha256=followup_digest(&followup).unwrap();
        assert!(matches!(validate_followup(&followup,owner_id),Err(OwnerFollowupError::InvalidRecord)));
        followup.profile_id=Some(ProfileId::from_uuid(uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000002").unwrap()));
        followup.integrity_sha256=followup_digest(&followup).unwrap();
        assert!(matches!(validate_followup(&followup,owner_id),Err(OwnerFollowupError::InvalidRecord)));
    }
    #[test]
    fn ingress_validation_rejects_v4_and_accepts_the_corrected_v7_request() {
        let mut request=OwnerFollowupRequest{
            idempotency_key:IdempotencyKey::from_uuid(uuid::Uuid::from_u128(0x5ed649a37934435682c2e752d8a93068)),
            task_id:TaskId::new(),owner_prompt:"Continue the same task with the requested research mode".into(),
            owner_iana_zone:"America/Phoenix".into(),session_started_at_ms:1_793_400_000_000,
            prompt_occurred_at_ms:1_793_400_001_000,received_at_ms:1_793_400_001_000};
        assert!(matches!(request.validate(),Err(OwnerFollowupError::InvalidRequest)));
        request.idempotency_key=IdempotencyKey::new();
        request.validate().unwrap();
    }
}

#[cfg(windows)]
fn write_record(
    root: &Path,
    staging: &Path,
    destination: &Path,
    value: &impl Serialize,
) -> Result<(), OwnerFollowupError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OwnerFollowupError::LimitExceeded);
    }
    let mut file = super::native_io::create_file(staging)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    validate_private_file(staging)?;
    super::native_io::rename_no_replace(staging, destination)?;
    sync_directory(root)
}
#[cfg(windows)]
fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T, OwnerFollowupError> {
    let file = super::native_io::private_file(path)?;
    if file.metadata()?.len() > MAX_RECORD_BYTES {
        return Err(OwnerFollowupError::UnsafeStateObject);
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OwnerFollowupError::LimitExceeded);
    }
    Ok(serde_json::from_slice(&bytes)?)
}
#[cfg(windows)]
fn create_private_directory(path: &Path) -> Result<(), OwnerFollowupError> {
    super::native_io::create_directory(path)?;
    if let Some(p) = path.parent() {
        sync_directory(p)?;
    }
    Ok(())
}
#[cfg(windows)]
fn validate_private_directory(path: &Path) -> Result<(), OwnerFollowupError> {
    super::native_io::directory(path).map_err(|_| OwnerFollowupError::UnsafeStateObject)
}
#[cfg(windows)]
fn validate_private_file(path: &Path) -> Result<(), OwnerFollowupError> {
    super::native_io::private_file(path)
        .map(drop)
        .map_err(|_| OwnerFollowupError::UnsafeStateObject)
}
#[cfg(windows)]
fn sync_directory(path: &Path) -> Result<(), OwnerFollowupError> {
    super::native_io::sync_directory(path)?;
    Ok(())
}
