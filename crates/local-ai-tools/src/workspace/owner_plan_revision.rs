use super::owner_followup::{OwnerFollowupError, OwnerFollowupManager};
use local_ai_core::{
    BranchId, DispositionId, EventId, GoalId, IdempotencyKey, InboxEntryId, MessageId, OwnerId,
    PlanId, Sha256Digest, TaskId,
};
use local_ai_memory::{
    ContextScope, Disposition, DispositionKind, MemoryStore, MemoryStoreError, MessageRole,
    NewMessage, PlanAmendment, PlanAmendmentReceipt, PlanNodeDefinition, PlanRevisionDraft,
    TimeContextInput, build_time_context,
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

const OWNER_PLAN_REVISION_VERSION: u16 = 1;
const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REVISIONS: usize = 100_000;

/// One non-authorizing exact successor-plan proposal derived from an already
/// classified owner revision request.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPlanRevisionProposalRequest {
    pub idempotency_key: IdempotencyKey,
    pub task_id: TaskId,
    pub source_followup_idempotency_key: IdempotencyKey,
    pub expected_source_followup_evidence_sha256: Sha256Digest,
    pub expected_source_classification_evidence_sha256: Sha256Digest,
    pub reason: String,
    pub budgets: BTreeMap<String, u64>,
    pub nodes: Vec<PlanNodeDefinition>,
    pub proposed_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPlanRevisionProposal {
    pub version: u16,
    pub owner_id: OwnerId,
    pub request: OwnerPlanRevisionProposalRequest,
    pub request_sha256: Sha256Digest,
    pub conversation_id: local_ai_core::ConversationId,
    pub branch_id: BranchId,
    pub profile_id: Option<local_ai_core::ProfileId>,
    pub project_id: Option<local_ai_core::ProjectId>,
    pub goal_id: GoalId,
    pub goal_integrity_sha256: Sha256Digest,
    pub plan_id: PlanId,
    pub previous_revision: u64,
    pub previous_integrity_sha256: Sha256Digest,
    pub revision: u64,
    pub approval_message_id: MessageId,
    pub approval_inbox_entry_id: InboxEntryId,
    pub disposition_id: DispositionId,
    pub plan_event_id: EventId,
    pub source_followup_message_id: MessageId,
    pub source_followup_integrity_sha256: Sha256Digest,
    pub source_classification_integrity_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPlanRevisionProposalReceipt {
    pub proposal: OwnerPlanRevisionProposal,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bytes: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerPlanRevisionDecisionKind {
    Approve,
    Reject,
}

/// One explicit owner product action over an exact retained proposal.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPlanRevisionDecisionRequest {
    pub idempotency_key: IdempotencyKey,
    pub expected_proposal_evidence_sha256: Sha256Digest,
    pub decision: OwnerPlanRevisionDecisionKind,
    pub owner_iana_zone: String,
    pub session_started_at_ms: i64,
    pub decided_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPlanRevisionDecision {
    pub version: u16,
    pub owner_id: OwnerId,
    pub request: OwnerPlanRevisionDecisionRequest,
    pub request_sha256: Sha256Digest,
    pub parent_message_id: MessageId,
    pub previous_owner_interaction_at_ms: i64,
    pub approval_message_content: String,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPlanRevisionDecisionSettlement {
    pub version: u16,
    pub owner_id: OwnerId,
    pub idempotency_key: IdempotencyKey,
    pub decision_integrity_sha256: Sha256Digest,
    pub amendment: Option<PlanAmendmentReceipt>,
    pub rejection_disposition: Option<Disposition>,
    pub disposition_sha256: Sha256Digest,
    pub settled_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPlanRevisionDecisionReceipt {
    pub decision: OwnerPlanRevisionDecision,
    pub decision_evidence_sha256: Sha256Digest,
    pub decision_evidence_bytes: u64,
    pub settlement: OwnerPlanRevisionDecisionSettlement,
    pub settlement_evidence_sha256: Sha256Digest,
    pub settlement_evidence_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPlanRevisionIntegrity {
    pub proposals: usize,
    pub pending: usize,
    pub approved: usize,
    pub rejected: usize,
}

pub struct OwnerPlanRevisionManager {
    root: PathBuf,
}

struct RevisionRecords {
    proposals: BTreeMap<IdempotencyKey, OwnerPlanRevisionProposal>,
    decisions: BTreeMap<IdempotencyKey, OwnerPlanRevisionDecision>,
    settlements: BTreeMap<IdempotencyKey, OwnerPlanRevisionDecisionSettlement>,
}

#[derive(Default)]
struct RevisionPaths {
    proposal: Vec<PathBuf>,
    proposal_staging: Vec<PathBuf>,
    decision: Vec<PathBuf>,
    decision_staging: Vec<PathBuf>,
    settlement: Vec<PathBuf>,
    settlement_staging: Vec<PathBuf>,
}

impl OwnerPlanRevisionManager {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, OwnerPlanRevisionError> {
        let root = root.as_ref();
        if !root.is_absolute() || root == Path::new("/") {
            return Err(OwnerPlanRevisionError::InvalidProfile);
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

    /// Retain a non-authorizing exact plan proposal tied to one classified
    /// owner revision request and the then-current immutable goal/plan.
    pub fn propose(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        followups: &OwnerFollowupManager,
        owner_id: OwnerId,
        request: &OwnerPlanRevisionProposalRequest,
    ) -> Result<OwnerPlanRevisionProposalReceipt, OwnerPlanRevisionError> {
        validate_proposal_request(request)?;
        let path = self.proposal_path(request.idempotency_key);
        if path_entry_exists(&path)? {
            let proposal: OwnerPlanRevisionProposal = read_record(&path)?;
            validate_proposal(&proposal, owner_id)?;
            if proposal.request != *request {
                return Err(OwnerPlanRevisionError::IdempotencyConflict);
            }
            verify_proposal_source(memory, evidence, followups, &proposal)?;
            let retained = verify_json_evidence(evidence, &proposal)?;
            return Ok(proposal_receipt(proposal, &retained));
        }
        if path_entry_exists(&self.proposal_staging_path(request.idempotency_key))? {
            return Err(OwnerPlanRevisionError::IncompletePublication);
        }
        let (followup, classification) = followups.revision_proposal_source(
            memory,
            evidence,
            owner_id,
            request.source_followup_idempotency_key,
            request.expected_source_followup_evidence_sha256,
            request.expected_source_classification_evidence_sha256,
        )?;
        if followup.request.task_id != request.task_id
            || request.proposed_at_ms < classification.request.classified_at_ms
        {
            return Err(OwnerPlanRevisionError::SourceMismatch);
        }
        let active = memory.active_goal_plan(request.task_id)?;
        if active.goal.goal_id != followup.goal_id
            || active.goal.integrity_sha256 != followup.goal_integrity_sha256
            || active.plan.plan_id != followup.plan_id
            || active.plan.revision != followup.plan_revision
            || active.plan.integrity_sha256 != followup.plan_integrity_sha256
        {
            return Err(OwnerPlanRevisionError::StaleProposal);
        }
        let revision = active
            .plan
            .revision
            .checked_add(1)
            .ok_or(OwnerPlanRevisionError::InvalidRequest)?;
        let mut proposal = OwnerPlanRevisionProposal {
            version: OWNER_PLAN_REVISION_VERSION,
            owner_id,
            request: request.clone(),
            request_sha256: digest_json(request)?,
            conversation_id: active.goal.conversation_id,
            branch_id: followup.branch_id,
            profile_id: active.goal.profile_id,
            project_id: active.goal.project_id,
            goal_id: active.goal.goal_id,
            goal_integrity_sha256: active.goal.integrity_sha256,
            plan_id: active.plan.plan_id,
            previous_revision: active.plan.revision,
            previous_integrity_sha256: active.plan.integrity_sha256,
            revision,
            approval_message_id: MessageId::new(),
            approval_inbox_entry_id: InboxEntryId::new(),
            disposition_id: DispositionId::new(),
            plan_event_id: EventId::new(),
            source_followup_message_id: followup.message_id,
            source_followup_integrity_sha256: followup.integrity_sha256,
            source_classification_integrity_sha256: classification.integrity_sha256,
            integrity_sha256: zero_digest(),
        };
        memory.validate_durable_plan_revision(
            &proposal_scope(&proposal),
            request.task_id,
            &plan_draft(&proposal, request.proposed_at_ms),
        )?;
        proposal.integrity_sha256 = proposal_digest(&proposal)?;
        let retained = evidence.put_bytes(&serde_json::to_vec(&proposal)?)?;
        write_record(
            &self.root,
            &self.proposal_staging_path(request.idempotency_key),
            &path,
            &proposal,
        )?;
        Ok(proposal_receipt(proposal, &retained))
    }

    /// Publish an explicit owner decision before replaying its owner-action
    /// message and approved amendment into durable memory.
    pub fn decide(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        followups: &OwnerFollowupManager,
        owner_id: OwnerId,
        request: &OwnerPlanRevisionDecisionRequest,
    ) -> Result<OwnerPlanRevisionDecisionReceipt, OwnerPlanRevisionError> {
        validate_decision_request(request)?;
        let proposal = self.load_proposal(request.idempotency_key, evidence, owner_id)?;
        let retained = verify_json_evidence(evidence, &proposal)?;
        if retained.sha256 != request.expected_proposal_evidence_sha256 {
            return Err(OwnerPlanRevisionError::ProposalMismatch);
        }
        verify_proposal_source(memory, evidence, followups, &proposal)?;
        let path = self.decision_path(request.idempotency_key);
        if path_entry_exists(&path)? {
            let decision: OwnerPlanRevisionDecision = read_record(&path)?;
            validate_decision(&decision, &proposal, evidence, owner_id)?;
            if decision.request != *request {
                return Err(OwnerPlanRevisionError::DecisionConflict);
            }
        } else {
            if path_entry_exists(&self.decision_staging_path(request.idempotency_key))? {
                return Err(OwnerPlanRevisionError::IncompletePublication);
            }
            if request.decision == OwnerPlanRevisionDecisionKind::Approve {
                memory.validate_durable_plan_revision(
                    &proposal_scope(&proposal),
                    proposal.request.task_id,
                    &plan_draft(&proposal, request.decided_at_ms),
                )?;
            }
            let decision = new_decision(memory, &proposal, request)?;
            evidence.put_bytes(&serde_json::to_vec(&decision)?)?;
            write_record(
                &self.root,
                &self.decision_staging_path(request.idempotency_key),
                &path,
                &decision,
            )?;
        }
        self.reconcile_all(memory, evidence, followups, owner_id)?;
        self.decision_receipt(request.idempotency_key, evidence, owner_id)
    }

    /// Recover staged records and replay every immutable owner decision.
    pub fn reconcile_all(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        followups: &OwnerFollowupManager,
        owner_id: OwnerId,
    ) -> Result<OwnerPlanRevisionIntegrity, OwnerPlanRevisionError> {
        self.recover_staging(evidence, owner_id)?;
        let records = self.load_records(evidence, owner_id)?;
        for proposal in records.proposals.values() {
            verify_proposal_source(memory, evidence, followups, proposal)?;
        }
        let mut decisions = records.decisions.iter().collect::<Vec<_>>();
        decisions.sort_by_key(|(_, decision)| {
            (decision.request.decided_at_ms, decision.parent_message_id)
        });
        for (key, decision) in decisions {
            let proposal = records
                .proposals
                .get(key)
                .ok_or(OwnerPlanRevisionError::InvalidRecord)?;
            let expected = replay_decision(memory, proposal, decision)?;
            let path = self.settlement_path(*key);
            if path_entry_exists(&path)? {
                let settlement: OwnerPlanRevisionDecisionSettlement = read_record(&path)?;
                validate_settlement(&settlement, decision, owner_id)?;
                verify_json_evidence(evidence, &settlement)?;
                if settlement != expected {
                    return Err(OwnerPlanRevisionError::SettlementMismatch);
                }
            } else {
                if path_entry_exists(&self.settlement_staging_path(*key))? {
                    return Err(OwnerPlanRevisionError::IncompletePublication);
                }
                evidence.put_bytes(&serde_json::to_vec(&expected)?)?;
                write_record(
                    &self.root,
                    &self.settlement_staging_path(*key),
                    &path,
                    &expected,
                )?;
            }
        }
        self.verify_all(memory, evidence, followups, owner_id)
    }

    /// Verify proposal sources, decision evidence, owner-action messages, and
    /// exact amendment or rejection settlements without changing state.
    pub fn verify_all(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        followups: &OwnerFollowupManager,
        owner_id: OwnerId,
    ) -> Result<OwnerPlanRevisionIntegrity, OwnerPlanRevisionError> {
        let paths = self.scan_paths()?;
        if !paths.proposal_staging.is_empty()
            || !paths.decision_staging.is_empty()
            || !paths.settlement_staging.is_empty()
        {
            return Err(OwnerPlanRevisionError::IncompletePublication);
        }
        let records = self.load_records_from_paths(&paths, evidence, owner_id)?;
        let mut integrity = OwnerPlanRevisionIntegrity {
            proposals: records.proposals.len(),
            pending: 0,
            approved: 0,
            rejected: 0,
        };
        for (key, proposal) in &records.proposals {
            verify_proposal_source(memory, evidence, followups, proposal)?;
            match records.decisions.get(key) {
                None => integrity.pending = integrity.pending.saturating_add(1),
                Some(decision) => {
                    let settlement = records
                        .settlements
                        .get(key)
                        .ok_or(OwnerPlanRevisionError::IncompletePublication)?;
                    verify_settlement_memory(memory, proposal, decision, settlement)?;
                    match decision.request.decision {
                        OwnerPlanRevisionDecisionKind::Approve => {
                            integrity.approved = integrity.approved.saturating_add(1);
                        }
                        OwnerPlanRevisionDecisionKind::Reject => {
                            integrity.rejected = integrity.rejected.saturating_add(1);
                        }
                    }
                }
            }
        }
        if records.decisions.len() != records.settlements.len()
            || records
                .decisions
                .keys()
                .any(|key| !records.proposals.contains_key(key))
            || records
                .settlements
                .keys()
                .any(|key| !records.decisions.contains_key(key))
        {
            return Err(OwnerPlanRevisionError::InvalidRecord);
        }
        Ok(integrity)
    }

    fn recover_staging(
        &self,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<(), OwnerPlanRevisionError> {
        let paths = self.scan_paths()?;
        for path in paths.proposal_staging {
            let proposal: OwnerPlanRevisionProposal = read_record(&path)?;
            validate_proposal(&proposal, owner_id)?;
            verify_json_evidence(evidence, &proposal)?;
            let destination = self.proposal_path(proposal.request.idempotency_key);
            if path != self.proposal_staging_path(proposal.request.idempotency_key)
                || path_entry_exists(&destination)?
            {
                return Err(OwnerPlanRevisionError::IncompletePublication);
            }
            fs::rename(path, destination)?;
            sync_directory(&self.root)?;
        }
        let paths = self.scan_paths()?;
        for path in paths.decision_staging {
            let decision: OwnerPlanRevisionDecision = read_record(&path)?;
            let proposal =
                self.load_proposal(decision.request.idempotency_key, evidence, owner_id)?;
            validate_decision(&decision, &proposal, evidence, owner_id)?;
            verify_json_evidence(evidence, &decision)?;
            let destination = self.decision_path(decision.request.idempotency_key);
            if path != self.decision_staging_path(decision.request.idempotency_key)
                || path_entry_exists(&destination)?
            {
                return Err(OwnerPlanRevisionError::IncompletePublication);
            }
            fs::rename(path, destination)?;
            sync_directory(&self.root)?;
        }
        let paths = self.scan_paths()?;
        for path in paths.settlement_staging {
            let settlement: OwnerPlanRevisionDecisionSettlement = read_record(&path)?;
            let decision: OwnerPlanRevisionDecision =
                read_record(&self.decision_path(settlement.idempotency_key))?;
            validate_settlement(&settlement, &decision, owner_id)?;
            verify_json_evidence(evidence, &settlement)?;
            let destination = self.settlement_path(settlement.idempotency_key);
            if path != self.settlement_staging_path(settlement.idempotency_key)
                || path_entry_exists(&destination)?
            {
                return Err(OwnerPlanRevisionError::IncompletePublication);
            }
            fs::rename(path, destination)?;
            sync_directory(&self.root)?;
        }
        Ok(())
    }

    fn load_records(
        &self,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<RevisionRecords, OwnerPlanRevisionError> {
        let paths = self.scan_paths()?;
        if !paths.proposal_staging.is_empty()
            || !paths.decision_staging.is_empty()
            || !paths.settlement_staging.is_empty()
        {
            return Err(OwnerPlanRevisionError::IncompletePublication);
        }
        self.load_records_from_paths(&paths, evidence, owner_id)
    }

    fn load_records_from_paths(
        &self,
        paths: &RevisionPaths,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<RevisionRecords, OwnerPlanRevisionError> {
        if paths.proposal.len() > MAX_REVISIONS
            || paths.decision.len() > MAX_REVISIONS
            || paths.settlement.len() > MAX_REVISIONS
        {
            return Err(OwnerPlanRevisionError::LimitExceeded);
        }
        let mut proposals = BTreeMap::new();
        for path in &paths.proposal {
            let proposal: OwnerPlanRevisionProposal = read_record(path)?;
            validate_proposal(&proposal, owner_id)?;
            verify_json_evidence(evidence, &proposal)?;
            if path != &self.proposal_path(proposal.request.idempotency_key)
                || proposals
                    .insert(proposal.request.idempotency_key, proposal)
                    .is_some()
            {
                return Err(OwnerPlanRevisionError::InvalidRecord);
            }
        }
        let mut decisions = BTreeMap::new();
        for path in &paths.decision {
            let decision: OwnerPlanRevisionDecision = read_record(path)?;
            let proposal = proposals
                .get(&decision.request.idempotency_key)
                .ok_or(OwnerPlanRevisionError::InvalidRecord)?;
            validate_decision(&decision, proposal, evidence, owner_id)?;
            verify_json_evidence(evidence, &decision)?;
            if path != &self.decision_path(decision.request.idempotency_key)
                || decisions
                    .insert(decision.request.idempotency_key, decision)
                    .is_some()
            {
                return Err(OwnerPlanRevisionError::InvalidRecord);
            }
        }
        let mut settlements = BTreeMap::new();
        for path in &paths.settlement {
            let settlement: OwnerPlanRevisionDecisionSettlement = read_record(path)?;
            let decision = decisions
                .get(&settlement.idempotency_key)
                .ok_or(OwnerPlanRevisionError::InvalidRecord)?;
            validate_settlement(&settlement, decision, owner_id)?;
            verify_json_evidence(evidence, &settlement)?;
            if path != &self.settlement_path(settlement.idempotency_key)
                || settlements
                    .insert(settlement.idempotency_key, settlement)
                    .is_some()
            {
                return Err(OwnerPlanRevisionError::InvalidRecord);
            }
        }
        Ok(RevisionRecords {
            proposals,
            decisions,
            settlements,
        })
    }

    fn scan_paths(&self) -> Result<RevisionPaths, OwnerPlanRevisionError> {
        let mut paths = RevisionPaths::default();
        let mut count = 0_usize;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            count = and_increment(count)?;
            if count > MAX_REVISIONS.saturating_mul(6) {
                return Err(OwnerPlanRevisionError::LimitExceeded);
            }
            let path = entry.path();
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| OwnerPlanRevisionError::InvalidRecord)?;
            let is_json = path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
            if name.starts_with("proposal-") && is_json {
                paths.proposal.push(path);
            } else if name.starts_with(".proposal-") && name.ends_with(".json.staging") {
                paths.proposal_staging.push(path);
            } else if name.starts_with("decision-") && is_json {
                paths.decision.push(path);
            } else if name.starts_with(".decision-") && name.ends_with(".json.staging") {
                paths.decision_staging.push(path);
            } else if name.starts_with("settlement-") && is_json {
                paths.settlement.push(path);
            } else if name.starts_with(".settlement-") && name.ends_with(".json.staging") {
                paths.settlement_staging.push(path);
            } else {
                return Err(OwnerPlanRevisionError::InvalidRecord);
            }
        }
        paths.proposal.sort();
        paths.proposal_staging.sort();
        paths.decision.sort();
        paths.decision_staging.sort();
        paths.settlement.sort();
        paths.settlement_staging.sort();
        Ok(paths)
    }

    fn load_proposal(
        &self,
        key: IdempotencyKey,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<OwnerPlanRevisionProposal, OwnerPlanRevisionError> {
        let proposal: OwnerPlanRevisionProposal = read_record(&self.proposal_path(key))?;
        validate_proposal(&proposal, owner_id)?;
        verify_json_evidence(evidence, &proposal)?;
        if proposal.request.idempotency_key != key {
            return Err(OwnerPlanRevisionError::ProposalMismatch);
        }
        Ok(proposal)
    }

    fn decision_receipt(
        &self,
        key: IdempotencyKey,
        evidence: &EvidenceStore,
        owner_id: OwnerId,
    ) -> Result<OwnerPlanRevisionDecisionReceipt, OwnerPlanRevisionError> {
        let decision: OwnerPlanRevisionDecision = read_record(&self.decision_path(key))?;
        let settlement: OwnerPlanRevisionDecisionSettlement =
            read_record(&self.settlement_path(key))?;
        if decision.owner_id != owner_id || settlement.owner_id != owner_id {
            return Err(OwnerPlanRevisionError::OwnerMismatch);
        }
        let decision_evidence = verify_json_evidence(evidence, &decision)?;
        let settlement_evidence = verify_json_evidence(evidence, &settlement)?;
        Ok(OwnerPlanRevisionDecisionReceipt {
            decision,
            decision_evidence_sha256: decision_evidence.sha256,
            decision_evidence_bytes: decision_evidence.bytes,
            settlement,
            settlement_evidence_sha256: settlement_evidence.sha256,
            settlement_evidence_bytes: settlement_evidence.bytes,
        })
    }

    fn proposal_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!("proposal-{key}.json"))
    }

    fn proposal_staging_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!(".proposal-{key}.json.staging"))
    }

    fn decision_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!("decision-{key}.json"))
    }

    fn decision_staging_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!(".decision-{key}.json.staging"))
    }

    fn settlement_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!("settlement-{key}.json"))
    }

    fn settlement_staging_path(&self, key: IdempotencyKey) -> PathBuf {
        self.root.join(format!(".settlement-{key}.json.staging"))
    }
}

fn and_increment(value: usize) -> Result<usize, OwnerPlanRevisionError> {
    value
        .checked_add(1)
        .ok_or(OwnerPlanRevisionError::LimitExceeded)
}

fn proposal_receipt(
    proposal: OwnerPlanRevisionProposal,
    evidence: &EvidenceReceipt,
) -> OwnerPlanRevisionProposalReceipt {
    OwnerPlanRevisionProposalReceipt {
        proposal,
        evidence_sha256: evidence.sha256,
        evidence_bytes: evidence.bytes,
    }
}

fn new_decision(
    memory: &MemoryStore,
    proposal: &OwnerPlanRevisionProposal,
    request: &OwnerPlanRevisionDecisionRequest,
) -> Result<OwnerPlanRevisionDecision, OwnerPlanRevisionError> {
    let parent = memory.latest_message(proposal.conversation_id, proposal.branch_id)?;
    let previous_owner = memory.latest_owner_message(proposal.conversation_id)?;
    if request.decided_at_ms < parent.occurred_at_ms
        || request.decided_at_ms < previous_owner.occurred_at_ms
    {
        return Err(OwnerPlanRevisionError::InvalidRequest);
    }
    build_time_context(&TimeContextInput {
        observed_utc_ms: request.decided_at_ms,
        owner_iana_zone: request.owner_iana_zone.clone(),
        session_started_at_ms: request.session_started_at_ms,
        previous_owner_interaction_at_ms: Some(previous_owner.occurred_at_ms),
    })
    .map_err(|_| OwnerPlanRevisionError::InvalidRequest)?;
    let mut decision = OwnerPlanRevisionDecision {
        version: OWNER_PLAN_REVISION_VERSION,
        owner_id: proposal.owner_id,
        request: request.clone(),
        request_sha256: digest_json(request)?,
        parent_message_id: parent.message_id,
        previous_owner_interaction_at_ms: previous_owner.occurred_at_ms,
        approval_message_content: decision_message_content(proposal, request),
        integrity_sha256: zero_digest(),
    };
    decision.integrity_sha256 = decision_digest(&decision)?;
    Ok(decision)
}

fn replay_decision(
    memory: &mut MemoryStore,
    proposal: &OwnerPlanRevisionProposal,
    decision: &OwnerPlanRevisionDecision,
) -> Result<OwnerPlanRevisionDecisionSettlement, OwnerPlanRevisionError> {
    validate_decision_shape(decision, proposal)?;
    memory.enqueue_owner_message(
        &NewMessage {
            message_id: proposal.approval_message_id,
            conversation_id: proposal.conversation_id,
            branch_id: proposal.branch_id,
            role: MessageRole::Owner,
            content: decision.approval_message_content.clone(),
            occurred_at_ms: decision.request.decided_at_ms,
            parent_message_id: Some(decision.parent_message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        },
        proposal.approval_inbox_entry_id,
        &decision.request.owner_iana_zone,
        decision.request.session_started_at_ms,
    )?;
    let disposition = decision_disposition(proposal, decision);
    let (amendment, rejection_disposition, disposition_sha256) = match decision.request.decision {
        OwnerPlanRevisionDecisionKind::Approve => {
            let amendment = memory.amend_durable_plan(&PlanAmendment {
                scope: proposal_scope(proposal),
                disposition: disposition.clone(),
                plan: plan_draft(proposal, decision.request.decided_at_ms),
                event_id: proposal.plan_event_id,
            })?;
            (Some(amendment), None, digest_json(&disposition)?)
        }
        OwnerPlanRevisionDecisionKind::Reject => {
            let digest = match memory
                .disposition_for(proposal.approval_inbox_entry_id, &proposal_scope(proposal))?
            {
                Some(stored) if stored == disposition => digest_json(&stored)?,
                Some(_) => return Err(OwnerPlanRevisionError::SettlementMismatch),
                None => memory.commit_disposition(&disposition, &proposal_scope(proposal))?,
            };
            (None, Some(disposition), digest)
        }
    };
    let mut settlement = OwnerPlanRevisionDecisionSettlement {
        version: OWNER_PLAN_REVISION_VERSION,
        owner_id: proposal.owner_id,
        idempotency_key: proposal.request.idempotency_key,
        decision_integrity_sha256: decision.integrity_sha256,
        amendment,
        rejection_disposition,
        disposition_sha256,
        settled_at_ms: decision.request.decided_at_ms,
        integrity_sha256: zero_digest(),
    };
    settlement.integrity_sha256 = settlement_digest(&settlement)?;
    Ok(settlement)
}

fn verify_proposal_source(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    followups: &OwnerFollowupManager,
    proposal: &OwnerPlanRevisionProposal,
) -> Result<(), OwnerPlanRevisionError> {
    let (followup, classification) = followups.revision_proposal_source(
        memory,
        evidence,
        proposal.owner_id,
        proposal.request.source_followup_idempotency_key,
        proposal.request.expected_source_followup_evidence_sha256,
        proposal
            .request
            .expected_source_classification_evidence_sha256,
    )?;
    if followup.request.task_id != proposal.request.task_id
        || followup.message_id != proposal.source_followup_message_id
        || followup.integrity_sha256 != proposal.source_followup_integrity_sha256
        || classification.integrity_sha256 != proposal.source_classification_integrity_sha256
        || followup.conversation_id != proposal.conversation_id
        || followup.branch_id != proposal.branch_id
        || followup.profile_id != proposal.profile_id
        || followup.project_id != proposal.project_id
        || followup.goal_id != proposal.goal_id
        || followup.goal_integrity_sha256 != proposal.goal_integrity_sha256
        || followup.plan_id != proposal.plan_id
        || followup.plan_revision != proposal.previous_revision
        || followup.plan_integrity_sha256 != proposal.previous_integrity_sha256
        || proposal.request.proposed_at_ms < classification.request.classified_at_ms
    {
        return Err(OwnerPlanRevisionError::SourceMismatch);
    }
    let goal = memory.durable_goal(proposal.goal_id)?;
    let prior = memory.durable_plan_revision(proposal.plan_id, proposal.previous_revision)?;
    if goal.task_id != proposal.request.task_id
        || goal.integrity_sha256 != proposal.goal_integrity_sha256
        || prior.goal_id != proposal.goal_id
        || prior.integrity_sha256 != proposal.previous_integrity_sha256
    {
        return Err(OwnerPlanRevisionError::SourceMismatch);
    }
    Ok(())
}

fn verify_decision_message(
    memory: &MemoryStore,
    proposal: &OwnerPlanRevisionProposal,
    decision: &OwnerPlanRevisionDecision,
) -> Result<(), OwnerPlanRevisionError> {
    let message = memory.message(proposal.approval_message_id)?;
    let time = memory.time_context(proposal.approval_message_id)?;
    if message.conversation_id != proposal.conversation_id
        || message.branch_id != proposal.branch_id
        || message.role != MessageRole::Owner
        || message.content != decision.approval_message_content
        || message.occurred_at_ms != decision.request.decided_at_ms
        || message.parent_message_id != Some(decision.parent_message_id)
        || message.retry_of_message_id.is_some()
        || message.edit_of_message_id.is_some()
        || time.observed_utc_ms != decision.request.decided_at_ms
        || time.owner_iana_zone != decision.request.owner_iana_zone
        || time.session_started_at_ms != decision.request.session_started_at_ms
        || time.previous_owner_interaction_at_ms != Some(decision.previous_owner_interaction_at_ms)
    {
        return Err(OwnerPlanRevisionError::SettlementMismatch);
    }
    Ok(())
}

fn verify_settlement_memory(
    memory: &MemoryStore,
    proposal: &OwnerPlanRevisionProposal,
    decision: &OwnerPlanRevisionDecision,
    settlement: &OwnerPlanRevisionDecisionSettlement,
) -> Result<(), OwnerPlanRevisionError> {
    verify_decision_message(memory, proposal, decision)?;
    let expected_disposition = decision_disposition(proposal, decision);
    let stored = memory
        .disposition_for(proposal.approval_inbox_entry_id, &proposal_scope(proposal))?
        .ok_or(OwnerPlanRevisionError::SettlementMismatch)?;
    if stored != expected_disposition || digest_json(&stored)? != settlement.disposition_sha256 {
        return Err(OwnerPlanRevisionError::SettlementMismatch);
    }
    match decision.request.decision {
        OwnerPlanRevisionDecisionKind::Approve => {
            let amendment = settlement
                .amendment
                .as_ref()
                .ok_or(OwnerPlanRevisionError::SettlementMismatch)?;
            let stored_plan = memory.durable_plan_revision(proposal.plan_id, proposal.revision)?;
            if amendment.plan != stored_plan
                || amendment.plan.goal_id != proposal.goal_id
                || amendment.plan.previous_revision != Some(proposal.previous_revision)
                || amendment.plan.previous_integrity_sha256
                    != Some(proposal.previous_integrity_sha256)
                || amendment.disposition_sha256 != settlement.disposition_sha256
            {
                return Err(OwnerPlanRevisionError::SettlementMismatch);
            }
        }
        OwnerPlanRevisionDecisionKind::Reject => {
            if settlement.rejection_disposition.as_ref() != Some(&stored) {
                return Err(OwnerPlanRevisionError::SettlementMismatch);
            }
        }
    }
    Ok(())
}

fn plan_draft(proposal: &OwnerPlanRevisionProposal, created_at_ms: i64) -> PlanRevisionDraft {
    PlanRevisionDraft {
        plan_id: proposal.plan_id,
        goal_id: proposal.goal_id,
        revision: proposal.revision,
        previous_revision: Some(proposal.previous_revision),
        previous_integrity_sha256: Some(proposal.previous_integrity_sha256),
        source_disposition_id: proposal.disposition_id,
        reason: proposal.request.reason.clone(),
        budgets: proposal.request.budgets.clone(),
        nodes: proposal.request.nodes.clone(),
        created_at_ms,
    }
}

fn decision_disposition(
    proposal: &OwnerPlanRevisionProposal,
    decision: &OwnerPlanRevisionDecision,
) -> Disposition {
    let (kind, goal_id, plan_id, plan_revision) = match decision.request.decision {
        OwnerPlanRevisionDecisionKind::Approve => (
            DispositionKind::AmendActive,
            Some(proposal.goal_id),
            Some(proposal.plan_id),
            Some(proposal.revision),
        ),
        OwnerPlanRevisionDecisionKind::Reject => (DispositionKind::AnswerOnly, None, None, None),
    };
    Disposition {
        disposition_id: proposal.disposition_id,
        inbox_entry_id: proposal.approval_inbox_entry_id,
        kind,
        goal_id,
        plan_id,
        plan_revision,
        occurred_at_ms: decision.request.decided_at_ms,
        rationale: match decision.request.decision {
            OwnerPlanRevisionDecisionKind::Approve => {
                "owner approved the exact retained successor-plan proposal".into()
            }
            OwnerPlanRevisionDecisionKind::Reject => {
                "owner rejected the exact retained successor-plan proposal".into()
            }
        },
    }
}

fn decision_message_content(
    proposal: &OwnerPlanRevisionProposal,
    request: &OwnerPlanRevisionDecisionRequest,
) -> String {
    let action = match request.decision {
        OwnerPlanRevisionDecisionKind::Approve => "approve",
        OwnerPlanRevisionDecisionKind::Reject => "reject",
    };
    format!(
        "OWNER_PLAN_REVISION_DECISION action={action} proposal_sha256={} plan_id={} revision={}",
        request.expected_proposal_evidence_sha256, proposal.plan_id, proposal.revision
    )
}

fn proposal_scope(proposal: &OwnerPlanRevisionProposal) -> ContextScope {
    ContextScope {
        owner_id: proposal.owner_id,
        profile_id: proposal.profile_id,
        project_id: proposal.project_id,
        conversation_id: Some(proposal.conversation_id),
    }
}

fn validate_proposal_request(
    request: &OwnerPlanRevisionProposalRequest,
) -> Result<(), OwnerPlanRevisionError> {
    if !request.idempotency_key.is_v7()
        || !request.task_id.is_v7()
        || !request.source_followup_idempotency_key.is_v7()
        || request.expected_source_followup_evidence_sha256 == zero_digest()
        || request.expected_source_classification_evidence_sha256 == zero_digest()
        || request.reason.is_empty()
        || request.reason.len() > 16 * 1024
        || request.reason.contains('\0')
        || request.budgets.is_empty()
        || request.budgets.len() > 64
        || request.nodes.is_empty()
        || request.nodes.len() > 4_096
        || request.proposed_at_ms < 0
        || request
            .budgets
            .iter()
            .any(|(key, value)| key.is_empty() || key.len() > 255 || *value == 0)
    {
        return Err(OwnerPlanRevisionError::InvalidRequest);
    }
    Ok(())
}

fn validate_decision_request(
    request: &OwnerPlanRevisionDecisionRequest,
) -> Result<(), OwnerPlanRevisionError> {
    if !request.idempotency_key.is_v7()
        || request.expected_proposal_evidence_sha256 == zero_digest()
        || request.owner_iana_zone.is_empty()
        || request.owner_iana_zone.len() > 255
        || request.session_started_at_ms < 0
        || request.decided_at_ms < request.session_started_at_ms
    {
        return Err(OwnerPlanRevisionError::InvalidRequest);
    }
    Ok(())
}

fn validate_proposal(
    proposal: &OwnerPlanRevisionProposal,
    owner_id: OwnerId,
) -> Result<(), OwnerPlanRevisionError> {
    validate_proposal_request(&proposal.request)?;
    if proposal.version != OWNER_PLAN_REVISION_VERSION
        || proposal.owner_id != owner_id
        || !proposal.owner_id.is_v7()
        || proposal.request_sha256 != digest_json(&proposal.request)?
        || !proposal.conversation_id.is_v7()
        || !proposal.branch_id.is_v7()
        || proposal.profile_id.is_some_and(|value| !value.is_v7())
        || proposal.project_id.is_some_and(|value| !value.is_v7())
        || !proposal.goal_id.is_v7()
        || proposal.goal_integrity_sha256 == zero_digest()
        || !proposal.plan_id.is_v7()
        || proposal.previous_revision == 0
        || proposal.previous_integrity_sha256 == zero_digest()
        || proposal.revision != proposal.previous_revision.saturating_add(1)
        || !proposal.approval_message_id.is_v7()
        || !proposal.approval_inbox_entry_id.is_v7()
        || !proposal.disposition_id.is_v7()
        || !proposal.plan_event_id.is_v7()
        || !proposal.source_followup_message_id.is_v7()
        || proposal.source_followup_integrity_sha256 == zero_digest()
        || proposal.source_classification_integrity_sha256 == zero_digest()
        || proposal.integrity_sha256 != proposal_digest(proposal)?
    {
        return Err(OwnerPlanRevisionError::InvalidRecord);
    }
    Ok(())
}

fn validate_decision(
    decision: &OwnerPlanRevisionDecision,
    proposal: &OwnerPlanRevisionProposal,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
) -> Result<(), OwnerPlanRevisionError> {
    validate_decision_request(&decision.request)?;
    let proposal_evidence = verify_json_evidence(evidence, proposal)?;
    if decision.version != OWNER_PLAN_REVISION_VERSION
        || decision.owner_id != owner_id
        || decision.owner_id != proposal.owner_id
        || decision.request.idempotency_key != proposal.request.idempotency_key
        || decision.request.expected_proposal_evidence_sha256 != proposal_evidence.sha256
        || decision.request.decided_at_ms < proposal.request.proposed_at_ms
        || decision.request_sha256 != digest_json(&decision.request)?
        || !decision.parent_message_id.is_v7()
        || decision.previous_owner_interaction_at_ms < 0
        || decision.approval_message_content
            != decision_message_content(proposal, &decision.request)
        || decision.integrity_sha256 != decision_digest(decision)?
    {
        return Err(OwnerPlanRevisionError::InvalidRecord);
    }
    Ok(())
}

fn validate_decision_shape(
    decision: &OwnerPlanRevisionDecision,
    proposal: &OwnerPlanRevisionProposal,
) -> Result<(), OwnerPlanRevisionError> {
    if decision.version != OWNER_PLAN_REVISION_VERSION
        || decision.owner_id != proposal.owner_id
        || decision.request.idempotency_key != proposal.request.idempotency_key
        || decision.request_sha256 != digest_json(&decision.request)?
        || decision.approval_message_content
            != decision_message_content(proposal, &decision.request)
        || decision.integrity_sha256 != decision_digest(decision)?
    {
        return Err(OwnerPlanRevisionError::InvalidRecord);
    }
    Ok(())
}

fn validate_settlement(
    settlement: &OwnerPlanRevisionDecisionSettlement,
    decision: &OwnerPlanRevisionDecision,
    owner_id: OwnerId,
) -> Result<(), OwnerPlanRevisionError> {
    if settlement.version != OWNER_PLAN_REVISION_VERSION
        || settlement.owner_id != owner_id
        || settlement.idempotency_key != decision.request.idempotency_key
        || settlement.decision_integrity_sha256 != decision.integrity_sha256
        || settlement.disposition_sha256 == zero_digest()
        || settlement.settled_at_ms != decision.request.decided_at_ms
        || settlement.integrity_sha256 != settlement_digest(settlement)?
    {
        return Err(OwnerPlanRevisionError::InvalidRecord);
    }
    let valid_shape = match decision.request.decision {
        OwnerPlanRevisionDecisionKind::Approve => {
            settlement.amendment.is_some() && settlement.rejection_disposition.is_none()
        }
        OwnerPlanRevisionDecisionKind::Reject => {
            settlement.amendment.is_none() && settlement.rejection_disposition.is_some()
        }
    };
    if !valid_shape {
        return Err(OwnerPlanRevisionError::InvalidRecord);
    }
    Ok(())
}

fn proposal_digest(
    proposal: &OwnerPlanRevisionProposal,
) -> Result<Sha256Digest, OwnerPlanRevisionError> {
    let mut unsigned = proposal.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn decision_digest(
    decision: &OwnerPlanRevisionDecision,
) -> Result<Sha256Digest, OwnerPlanRevisionError> {
    let mut unsigned = decision.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn settlement_digest(
    settlement: &OwnerPlanRevisionDecisionSettlement,
) -> Result<Sha256Digest, OwnerPlanRevisionError> {
    let mut unsigned = settlement.clone();
    unsigned.integrity_sha256 = zero_digest();
    digest_json(&unsigned)
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, OwnerPlanRevisionError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

fn verify_json_evidence(
    evidence: &EvidenceStore,
    value: &impl Serialize,
) -> Result<EvidenceReceipt, OwnerPlanRevisionError> {
    let bytes = serde_json::to_vec(value)?;
    let digest = Sha256Digest::hash(&bytes);
    let retained = evidence.verify(digest)?;
    let observed = evidence.read_verified(digest, retained.bytes, MAX_RECORD_BYTES)?;
    if observed != bytes {
        return Err(OwnerPlanRevisionError::EvidenceMismatch);
    }
    Ok(retained)
}

#[cfg(target_os="linux")]
fn write_record(
    root: &Path,
    staging: &Path,
    destination: &Path,
    value: &impl Serialize,
) -> Result<(), OwnerPlanRevisionError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OwnerPlanRevisionError::LimitExceeded);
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
fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T, OwnerPlanRevisionError> {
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
        return Err(OwnerPlanRevisionError::UnsafeStateObject);
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OwnerPlanRevisionError::LimitExceeded);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(target_os="linux")]
fn create_private_directory(path: &Path) -> Result<(), OwnerPlanRevisionError> {
    match fs::symlink_metadata(path) {
        Ok(_) => validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            sync_directory(
                path.parent()
                    .ok_or(OwnerPlanRevisionError::UnsafeStateObject)?,
            )?;
            validate_private_directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os="linux")]
fn validate_private_directory(path: &Path) -> Result<(), OwnerPlanRevisionError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(OwnerPlanRevisionError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(target_os="linux")]
fn validate_private_file(path: &Path) -> Result<(), OwnerPlanRevisionError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(OwnerPlanRevisionError::UnsafeStateObject);
    }
    Ok(())
}

fn path_entry_exists(path: &Path) -> Result<bool, OwnerPlanRevisionError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os="linux")]
fn sync_directory(path: &Path) -> Result<(), OwnerPlanRevisionError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum OwnerPlanRevisionError {
    #[error("owner plan-revision journal profile is invalid")]
    InvalidProfile,
    #[error("owner plan-revision request is invalid")]
    InvalidRequest,
    #[error("owner plan-revision record belongs to another owner")]
    OwnerMismatch,
    #[error("owner plan-revision idempotency key was reused for different content")]
    IdempotencyConflict,
    #[error("owner plan-revision decision differs from its immutable prior decision")]
    DecisionConflict,
    #[error("owner plan-revision proposal evidence does not match")]
    ProposalMismatch,
    #[error("owner revision source does not match the retained proposal")]
    SourceMismatch,
    #[error("owner plan-revision proposal is stale")]
    StaleProposal,
    #[error("owner plan-revision publication is incomplete")]
    IncompletePublication,
    #[error("owner plan-revision record is invalid")]
    InvalidRecord,
    #[error("owner plan-revision evidence bytes do not match")]
    EvidenceMismatch,
    #[error("owner plan-revision settlement differs from durable memory")]
    SettlementMismatch,
    #[error("owner plan-revision journal exceeded its hard bound")]
    LimitExceeded,
    #[error("owner plan-revision journal contains an unsafe state object")]
    UnsafeStateObject,
    #[error(transparent)]
    Followup(#[from] OwnerFollowupError),
    #[error(transparent)]
    Memory(#[from] MemoryStoreError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(windows)]
fn write_record(
    root: &Path,
    staging: &Path,
    destination: &Path,
    value: &impl Serialize,
) -> Result<(), OwnerPlanRevisionError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OwnerPlanRevisionError::LimitExceeded);
    }
    let mut file = super::native_io::create_file(staging)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    validate_private_file(staging)?;
    super::native_io::rename_no_replace(staging, destination)?;
    sync_directory(root)
}
#[cfg(windows)]
fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T, OwnerPlanRevisionError> {
    let file = super::native_io::private_file(path)?;
    if file.metadata()?.len() > MAX_RECORD_BYTES {
        return Err(OwnerPlanRevisionError::UnsafeStateObject);
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OwnerPlanRevisionError::LimitExceeded);
    }
    Ok(serde_json::from_slice(&bytes)?)
}
#[cfg(windows)]
fn create_private_directory(path: &Path) -> Result<(), OwnerPlanRevisionError> {
    super::native_io::create_directory(path)?;
    if let Some(p) = path.parent() {
        sync_directory(p)?;
    }
    Ok(())
}
#[cfg(windows)]
fn validate_private_directory(path: &Path) -> Result<(), OwnerPlanRevisionError> {
    super::native_io::directory(path).map_err(|_| OwnerPlanRevisionError::UnsafeStateObject)
}
#[cfg(windows)]
fn validate_private_file(path: &Path) -> Result<(), OwnerPlanRevisionError> {
    super::native_io::private_file(path)
        .map(drop)
        .map_err(|_| OwnerPlanRevisionError::UnsafeStateObject)
}
#[cfg(windows)]
fn sync_directory(path: &Path) -> Result<(), OwnerPlanRevisionError> {
    super::native_io::sync_directory(path)?;
    Ok(())
}
