//! Durable, owner-approved development-workbench policy.
//!
//! This module is deliberately provider-neutral.  It owns the state that a
//! model must not be asked to remember: exact goal/plan pins, candidate and
//! evidence identities, causal failure history, completion ordering, and the
//! single-writer model permit.  Model-facing views use packet-local semantic
//! labels only.

use crate::{CodingQualificationFailure, CodingQualificationReport, CodingVerifierStatus};
use local_ai_core::{
    FailureObservationId, GoalId, PlanId, PlanNodeId, Sha256Digest, TaskId, WorkbenchId,
};
use local_ai_host::private_fs;
use local_ai_store::EvidenceStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{BufRead as _, BufReader, Write as _},
    path::{Path, PathBuf},
};
use thiserror::Error;

const WORKBENCH_VERSION: u16 = 1;
const DEFINITION_FILE: &str = "workbench.json";
const EVENTS_FILE: &str = "events.jsonl";
const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;
const MAX_JOURNAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 32 * 1024;
const MAX_ITEMS: usize = 4_096;

/// Exact owner-approved binding required before execution can begin.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchDefinitionDraft {
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub goal_integrity_sha256: Sha256Digest,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub node_label: String,
    pub workspace_revision: String,
    pub source_snapshot_sha256: Sha256Digest,
    pub owner_approval_sha256: Sha256Digest,
    pub material_scope_sha256: Sha256Digest,
    pub architecture_sha256: Sha256Digest,
    pub dependencies_sha256: Sha256Digest,
    pub acceptance_sha256: Sha256Digest,
    pub verifier_identity_sha256: Sha256Digest,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchDefinition {
    pub version: u16,
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub goal_integrity_sha256: Sha256Digest,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub node_label: String,
    pub workspace_revision: String,
    pub source_snapshot_sha256: Sha256Digest,
    pub owner_approval_sha256: Sha256Digest,
    pub material_scope_sha256: Sha256Digest,
    pub architecture_sha256: Sha256Digest,
    pub dependencies_sha256: Sha256Digest,
    pub acceptance_sha256: Sha256Digest,
    pub verifier_identity_sha256: Sha256Digest,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkbenchStatus {
    Ready,
    Working,
    Checkpointed,
    Submitted,
    Qualifying,
    Auditing,
    Verifying,
    AwaitingOwnerPromotion,
    Completed,
    Rejected,
    CannotExecute,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureRelation {
    SameCause,
    Consequence,
    Replacement,
    Independent,
    Unknown,
}

/// One controller-bound failure observation.  There is intentionally no retry
/// count or exhausted state.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchFailureObservationDraft {
    pub observation_id: FailureObservationId,
    pub parent_observation_id: Option<FailureObservationId>,
    pub relation: FailureRelation,
    pub candidate_revision_sha256: Sha256Digest,
    pub route_label: String,
    pub diagnosis: String,
    pub evidence_sha256: Sha256Digest,
    pub discriminating_check_sha256: Option<Sha256Digest>,
    pub observed_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchFailureObservation {
    pub ordinal: u64,
    pub observation_id: FailureObservationId,
    pub parent_observation_id: Option<FailureObservationId>,
    pub relation: FailureRelation,
    pub candidate_revision_sha256: Sha256Digest,
    pub route_label: String,
    pub diagnosis: String,
    pub evidence_sha256: Sha256Digest,
    pub discriminating_check_sha256: Option<Sha256Digest>,
    pub observed_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// Controller-private route ancestry. The model sees only the semantic route
/// labels; the append-only workbench retains the exact rationale evidence and
/// time so a controller restart can replay the same replan without adding a
/// second history edge.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchRouteReplan {
    pub prior_route_label: String,
    pub new_route_label: String,
    pub rationale_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkbenchEvidenceClass {
    GoalPlan,
    SourceSnapshot,
    Action,
    Diff,
    Research,
    Check,
    Telemetry,
    Failure,
    Audit,
    Verifier,
    Checkpoint,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchEvidenceRef {
    pub class: WorkbenchEvidenceClass,
    pub label: String,
    pub evidence_sha256: Sha256Digest,
    /// Evidence is descriptive only.  In particular, retrieved research can
    /// never grant a capability or authorize mutation.
    pub grants_authority: bool,
    pub recorded_at_ms: i64,
}

/// Controller-private exact submission projection. Unlike the model view,
/// this exposes the retained hashes needed to reconcile a crash between the
/// workbench journal and the durable coordination store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkbenchSubmissionPin {
    pub candidate_revision_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub artifact_diff_sha256: Sha256Digest,
    pub unresolved_observations_sha256: Sha256Digest,
    pub deterministic_checks_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkbenchQualificationPin {
    pub candidate_revision_sha256: Sha256Digest,
    pub passed: bool,
    pub evidence_sha256: Sha256Digest,
}

/// Exact completed publication bound to the final owner promotion decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkbenchPromotionPin {
    pub owner_approval_sha256: Sha256Digest,
    pub promoted_artifact_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkbenchAuditDisposition {
    NoIssueFound,
    RepairRequired,
    Abort,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum WorkbenchEvent {
    Started {
        occurred_at_ms: i64,
    },
    EvidenceRecorded {
        evidence: WorkbenchEvidenceRef,
    },
    FailureObserved {
        observation: WorkbenchFailureObservation,
    },
    RouteReplanned {
        prior_route_label: String,
        new_route_label: String,
        rationale_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
    Checkpointed {
        checkpoint_sha256: Sha256Digest,
        reason: String,
        occurred_at_ms: i64,
    },
    Resumed {
        checkpoint_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
    Submitted {
        candidate_revision_sha256: Sha256Digest,
        requirements_sha256: Sha256Digest,
        artifact_diff_sha256: Sha256Digest,
        unresolved_observations_sha256: Sha256Digest,
        deterministic_checks_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
    QualificationSettled {
        candidate_revision_sha256: Sha256Digest,
        passed: bool,
        evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
    AuditSettled {
        candidate_revision_sha256: Sha256Digest,
        disposition: WorkbenchAuditDisposition,
        result_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
    VerificationSettled {
        candidate_revision_sha256: Sha256Digest,
        verifier_identity_sha256: Sha256Digest,
        passed: bool,
        evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
    Rejected {
        reason: String,
        occurred_at_ms: i64,
    },
    CannotExecute {
        boundary: String,
        evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
    OwnerPromotionRecorded {
        owner_approval_sha256: Sha256Digest,
        promoted_artifact_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkbenchEventRecord {
    version: u16,
    sequence: u64,
    previous_record_sha256: Option<Sha256Digest>,
    event: WorkbenchEvent,
    record_sha256: Sha256Digest,
}

#[derive(Serialize)]
struct WorkbenchEventIdentity<'a> {
    version: u16,
    sequence: u64,
    previous_record_sha256: Option<Sha256Digest>,
    event: &'a WorkbenchEvent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WorkbenchProjection {
    status: WorkbenchStatus,
    records: u64,
    last_record_sha256: Option<Sha256Digest>,
    candidate_revision_sha256: Option<Sha256Digest>,
    submitted_requirements_sha256: Option<Sha256Digest>,
    submitted_artifact_diff_sha256: Option<Sha256Digest>,
    submitted_unresolved_sha256: Option<Sha256Digest>,
    submitted_checks_sha256: Option<Sha256Digest>,
    qualification_passed: bool,
    qualification_evidence_sha256: Option<Sha256Digest>,
    audit_by_candidate: BTreeMap<Sha256Digest, Sha256Digest>,
    failures: Vec<WorkbenchFailureObservation>,
    replans: Vec<WorkbenchRouteReplan>,
    evidence: Vec<WorkbenchEvidenceRef>,
    last_checkpoint_sha256: Option<Sha256Digest>,
    promotion: Option<WorkbenchPromotionPin>,
    last_occurred_at_ms: Option<i64>,
    terminal_outcome: Option<WorkbenchTerminalOutcome>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum WorkbenchTerminalOutcome {
    Rejected {
        reason: String,
        occurred_at_ms: i64,
    },
    CannotExecute {
        boundary: String,
        evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    },
}

impl Default for WorkbenchProjection {
    fn default() -> Self {
        Self {
            status: WorkbenchStatus::Ready,
            records: 0,
            last_record_sha256: None,
            candidate_revision_sha256: None,
            submitted_requirements_sha256: None,
            submitted_artifact_diff_sha256: None,
            submitted_unresolved_sha256: None,
            submitted_checks_sha256: None,
            qualification_passed: false,
            qualification_evidence_sha256: None,
            audit_by_candidate: BTreeMap::new(),
            failures: Vec::new(),
            replans: Vec::new(),
            evidence: Vec::new(),
            last_checkpoint_sha256: None,
            promotion: None,
            last_occurred_at_ms: None,
            terminal_outcome: None,
        }
    }
}

/// Owner-private append-only workbench ledger.
pub struct PersistentWorkbench {
    root: PathBuf,
    definition: WorkbenchDefinition,
    journal: File,
    projection: WorkbenchProjection,
}

impl PersistentWorkbench {
    /// Create an exact approved workbench before a model is dispatched.
    pub fn create(
        root: impl AsRef<Path>,
        draft: WorkbenchDefinitionDraft,
    ) -> Result<Self, WorkbenchError> {
        validate_definition_draft(&draft)?;
        let definition = definition(draft)?;
        let root = root.as_ref();
        private_fs::create_directory(root)?;
        validate_private_directory(root)?;
        let definition_path = root.join(DEFINITION_FILE);
        let mut definition_file = private_fs::create_file(&definition_path, false)?;
        let mut definition_bytes = serde_json::to_vec(&definition)?;
        definition_bytes.push(b'\n');
        definition_file.write_all(&definition_bytes)?;
        definition_file.sync_all()?;
        let journal = private_fs::create_file(&root.join(EVENTS_FILE), true)?;
        journal.sync_all()?;
        sync_directory(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            definition,
            journal,
            projection: WorkbenchProjection::default(),
        })
    }

    /// Reopen and independently replay the complete retained prefix.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WorkbenchError> {
        let root = root.as_ref();
        validate_private_directory(root)?;
        let definition = load_definition(root)?;
        let projection = load_events(root, &definition)?;
        let journal_path = root.join(EVENTS_FILE);
        validate_private_file(&journal_path)?;
        let journal = OpenOptions::new().append(true).open(journal_path)?;
        Ok(Self {
            root: root.to_path_buf(),
            definition,
            journal,
            projection,
        })
    }

    #[must_use]
    pub const fn definition(&self) -> &WorkbenchDefinition {
        &self.definition
    }

    #[must_use]
    pub const fn status(&self) -> WorkbenchStatus {
        self.projection.status
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub const fn last_checkpoint_sha256(&self) -> Option<Sha256Digest> {
        self.projection.last_checkpoint_sha256
    }

    #[must_use]
    pub const fn last_occurred_at_ms(&self) -> Option<i64> {
        self.projection.last_occurred_at_ms
    }

    /// Exact controller-private causal observations. Model projections use
    /// packet-local labels instead of exposing these identities.
    #[must_use]
    pub fn failure_observations(&self) -> &[WorkbenchFailureObservation] {
        &self.projection.failures
    }

    /// Exact retained route ancestry for restart reconciliation.
    #[must_use]
    pub fn route_replans(&self) -> &[WorkbenchRouteReplan] {
        &self.projection.replans
    }

    #[must_use]
    pub const fn submission_pin(&self) -> Option<WorkbenchSubmissionPin> {
        match (
            self.projection.candidate_revision_sha256,
            self.projection.submitted_requirements_sha256,
            self.projection.submitted_artifact_diff_sha256,
            self.projection.submitted_unresolved_sha256,
            self.projection.submitted_checks_sha256,
        ) {
            (
                Some(candidate_revision_sha256),
                Some(requirements_sha256),
                Some(artifact_diff_sha256),
                Some(unresolved_observations_sha256),
                Some(deterministic_checks_sha256),
            ) => Some(WorkbenchSubmissionPin {
                candidate_revision_sha256,
                requirements_sha256,
                artifact_diff_sha256,
                unresolved_observations_sha256,
                deterministic_checks_sha256,
            }),
            _ => None,
        }
    }

    #[must_use]
    pub const fn qualification_pin(&self) -> Option<WorkbenchQualificationPin> {
        match (
            self.projection.candidate_revision_sha256,
            self.projection.qualification_evidence_sha256,
        ) {
            (Some(candidate_revision_sha256), Some(evidence_sha256)) => {
                Some(WorkbenchQualificationPin {
                    candidate_revision_sha256,
                    passed: self.projection.qualification_passed,
                    evidence_sha256,
                })
            }
            _ => None,
        }
    }

    #[must_use]
    pub const fn promotion_pin(&self) -> Option<WorkbenchPromotionPin> {
        self.projection.promotion
    }

    pub fn start(&mut self, occurred_at_ms: i64) -> Result<(), WorkbenchError> {
        self.append(WorkbenchEvent::Started { occurred_at_ms })
    }

    pub fn record_evidence(
        &mut self,
        class: WorkbenchEvidenceClass,
        label: &str,
        evidence_sha256: Sha256Digest,
        recorded_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        validate_text(label, "evidence label")?;
        require_nonzero(evidence_sha256, "evidence digest")?;
        self.append(WorkbenchEvent::EvidenceRecorded {
            evidence: WorkbenchEvidenceRef {
                class,
                label: label.to_owned(),
                evidence_sha256,
                grants_authority: false,
                recorded_at_ms,
            },
        })
    }

    pub fn observe_failure(
        &mut self,
        draft: WorkbenchFailureObservationDraft,
    ) -> Result<WorkbenchFailureObservation, WorkbenchError> {
        if let Some(existing) = self
            .projection
            .failures
            .iter()
            .find(|observation| observation.observation_id == draft.observation_id)
        {
            let exact_replay = existing.parent_observation_id == draft.parent_observation_id
                && existing.relation == draft.relation
                && existing.candidate_revision_sha256 == draft.candidate_revision_sha256
                && existing.route_label == draft.route_label
                && existing.diagnosis == draft.diagnosis
                && existing.evidence_sha256 == draft.evidence_sha256
                && existing.discriminating_check_sha256 == draft.discriminating_check_sha256
                && existing.observed_at_ms == draft.observed_at_ms;
            return if exact_replay {
                Ok(existing.clone())
            } else {
                Err(WorkbenchError::StaleRevision)
            };
        }
        if !matches!(
            self.projection.status,
            WorkbenchStatus::Working | WorkbenchStatus::Qualifying | WorkbenchStatus::Verifying
        ) {
            return Err(WorkbenchError::IllegalTransition);
        }
        validate_failure_draft(&draft, &self.projection.failures)?;
        let mut observation = WorkbenchFailureObservation {
            ordinal: u64::try_from(self.projection.failures.len())
                .map_err(|_| WorkbenchError::LimitExceeded)?
                .saturating_add(1),
            observation_id: draft.observation_id,
            parent_observation_id: draft.parent_observation_id,
            relation: draft.relation,
            candidate_revision_sha256: draft.candidate_revision_sha256,
            route_label: draft.route_label,
            diagnosis: draft.diagnosis,
            evidence_sha256: draft.evidence_sha256,
            discriminating_check_sha256: draft.discriminating_check_sha256,
            observed_at_ms: draft.observed_at_ms,
            integrity_sha256: zero_digest(),
        };
        observation.integrity_sha256 = digest_json(&observation)?;
        self.append(WorkbenchEvent::FailureObserved {
            observation: observation.clone(),
        })?;
        Ok(observation)
    }

    pub fn replan_route(
        &mut self,
        prior_route_label: &str,
        new_route_label: &str,
        rationale_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        let replan = WorkbenchRouteReplan {
            prior_route_label: prior_route_label.to_owned(),
            new_route_label: new_route_label.to_owned(),
            rationale_sha256,
            occurred_at_ms,
        };
        if self.projection.replans.contains(&replan) {
            return Ok(());
        }
        validate_text(prior_route_label, "prior route label")?;
        validate_text(new_route_label, "new route label")?;
        if prior_route_label == new_route_label {
            return Err(WorkbenchError::InvalidInput("replan route"));
        }
        require_nonzero(rationale_sha256, "replan rationale")?;
        self.append(WorkbenchEvent::RouteReplanned {
            prior_route_label: prior_route_label.to_owned(),
            new_route_label: new_route_label.to_owned(),
            rationale_sha256,
            occurred_at_ms,
        })
    }

    pub fn checkpoint(
        &mut self,
        checkpoint_sha256: Sha256Digest,
        reason: &str,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        require_nonzero(checkpoint_sha256, "checkpoint")?;
        validate_text(reason, "checkpoint reason")?;
        self.append(WorkbenchEvent::Checkpointed {
            checkpoint_sha256,
            reason: reason.to_owned(),
            occurred_at_ms,
        })
    }

    pub fn resume(
        &mut self,
        checkpoint_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        self.append(WorkbenchEvent::Resumed {
            checkpoint_sha256,
            occurred_at_ms,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &mut self,
        candidate_revision_sha256: Sha256Digest,
        requirements_sha256: Sha256Digest,
        artifact_diff_sha256: Sha256Digest,
        unresolved_observations_sha256: Sha256Digest,
        deterministic_checks_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        for (digest, name) in [
            (candidate_revision_sha256, "candidate"),
            (requirements_sha256, "requirements"),
            (artifact_diff_sha256, "artifact diff"),
            (unresolved_observations_sha256, "unresolved observations"),
            (deterministic_checks_sha256, "deterministic checks"),
        ] {
            require_nonzero(digest, name)?;
        }
        self.append(WorkbenchEvent::Submitted {
            candidate_revision_sha256,
            requirements_sha256,
            artifact_diff_sha256,
            unresolved_observations_sha256,
            deterministic_checks_sha256,
            occurred_at_ms,
        })
    }

    pub fn settle_qualification(
        &mut self,
        candidate_revision_sha256: Sha256Digest,
        passed: bool,
        evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        self.append(WorkbenchEvent::QualificationSettled {
            candidate_revision_sha256,
            passed,
            evidence_sha256,
            occurred_at_ms,
        })
    }

    pub fn settle_audit(
        &mut self,
        candidate_revision_sha256: Sha256Digest,
        disposition: WorkbenchAuditDisposition,
        result_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        self.append(WorkbenchEvent::AuditSettled {
            candidate_revision_sha256,
            disposition,
            result_sha256,
            occurred_at_ms,
        })
    }

    pub fn settle_verification(
        &mut self,
        candidate_revision_sha256: Sha256Digest,
        verifier_identity_sha256: Sha256Digest,
        passed: bool,
        evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        self.append(WorkbenchEvent::VerificationSettled {
            candidate_revision_sha256,
            verifier_identity_sha256,
            passed,
            evidence_sha256,
            occurred_at_ms,
        })
    }

    pub fn reject(&mut self, reason: &str, occurred_at_ms: i64) -> Result<(), WorkbenchError> {
        if let Some(WorkbenchTerminalOutcome::Rejected {
            reason: prior_reason,
            occurred_at_ms: prior_time,
        }) = &self.projection.terminal_outcome
        {
            return if prior_reason == reason && *prior_time == occurred_at_ms {
                Ok(())
            } else {
                Err(WorkbenchError::StaleRevision)
            };
        }
        validate_text(reason, "rejection reason")?;
        self.append(WorkbenchEvent::Rejected {
            reason: reason.to_owned(),
            occurred_at_ms,
        })
    }

    pub fn cannot_execute(
        &mut self,
        boundary: &str,
        evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        if let Some(WorkbenchTerminalOutcome::CannotExecute {
            boundary: prior_boundary,
            evidence_sha256: prior_evidence,
            occurred_at_ms: prior_time,
        }) = &self.projection.terminal_outcome
        {
            return if prior_boundary == boundary
                && *prior_evidence == evidence_sha256
                && *prior_time == occurred_at_ms
            {
                Ok(())
            } else {
                Err(WorkbenchError::StaleRevision)
            };
        }
        validate_text(boundary, "cannot-execute boundary")?;
        require_nonzero(evidence_sha256, "cannot-execute evidence")?;
        self.append(WorkbenchEvent::CannotExecute {
            boundary: boundary.to_owned(),
            evidence_sha256,
            occurred_at_ms,
        })
    }

    /// Record an owner-performed promotion.  The workbench never performs or
    /// implies the promotion itself.
    pub fn record_owner_promotion(
        &mut self,
        owner_approval_sha256: Sha256Digest,
        promoted_artifact_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<(), WorkbenchError> {
        if let Some(prior) = self.projection.promotion {
            return if prior
                == (WorkbenchPromotionPin {
                    owner_approval_sha256,
                    promoted_artifact_sha256,
                    occurred_at_ms,
                }) {
                Ok(())
            } else {
                Err(WorkbenchError::StaleRevision)
            };
        }
        require_nonzero(owner_approval_sha256, "owner promotion approval")?;
        require_nonzero(promoted_artifact_sha256, "promoted artifact")?;
        self.append(WorkbenchEvent::OwnerPromotionRecorded {
            owner_approval_sha256,
            promoted_artifact_sha256,
            occurred_at_ms,
        })
    }

    #[must_use]
    pub fn model_view(&self) -> WorkbenchModelView {
        WorkbenchModelView {
            status: self.projection.status,
            node_label: self.definition.node_label.clone(),
            current_candidate_label: self
                .projection
                .candidate_revision_sha256
                .map(|_| "current-candidate".to_owned()),
            failures: self
                .projection
                .failures
                .iter()
                .map(|failure| WorkbenchModelFailure {
                    label: format!("observation-{}", failure.ordinal),
                    parent_label: failure.parent_observation_id.and_then(|parent| {
                        self.projection
                            .failures
                            .iter()
                            .find(|candidate| candidate.observation_id == parent)
                            .map(|candidate| format!("observation-{}", candidate.ordinal))
                    }),
                    relation: failure.relation,
                    route_label: failure.route_label.clone(),
                    diagnosis: failure.diagnosis.clone(),
                    discriminating_check_required: failure.relation == FailureRelation::Unknown,
                })
                .collect(),
        }
    }

    #[must_use]
    pub fn query_evidence(
        &self,
        class: Option<WorkbenchEvidenceClass>,
    ) -> WorkbenchEvidenceQueryResult {
        let records = self
            .projection
            .evidence
            .iter()
            .filter(|record| class.is_none_or(|expected| record.class == expected))
            .cloned()
            .collect::<Vec<_>>();
        if records.is_empty() {
            WorkbenchEvidenceQueryResult::Unknown {
                reason: "no retained evidence exists for the requested class".to_owned(),
            }
        } else {
            WorkbenchEvidenceQueryResult::Found { records }
        }
    }

    pub fn integrity_check(&self) -> Result<(), WorkbenchError> {
        let definition = load_definition(&self.root)?;
        let projection = load_events(&self.root, &definition)?;
        if definition != self.definition || projection != self.projection {
            return Err(WorkbenchError::IntegrityMismatch);
        }
        Ok(())
    }

    fn append(&mut self, event: WorkbenchEvent) -> Result<(), WorkbenchError> {
        validate_transition(&self.definition, &self.projection, &event)?;
        let sequence = self
            .projection
            .records
            .checked_add(1)
            .ok_or(WorkbenchError::LimitExceeded)?;
        let record_sha256 = digest_json(&WorkbenchEventIdentity {
            version: WORKBENCH_VERSION,
            sequence,
            previous_record_sha256: self.projection.last_record_sha256,
            event: &event,
        })?;
        let record = WorkbenchEventRecord {
            version: WORKBENCH_VERSION,
            sequence,
            previous_record_sha256: self.projection.last_record_sha256,
            event,
            record_sha256,
        };
        let mut bytes = serde_json::to_vec(&record)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(WorkbenchError::RecordTooLarge);
        }
        bytes.push(b'\n');
        let journal_path = self.root.join(EVENTS_FILE);
        let existing = fs::metadata(&journal_path)?.len();
        if existing.saturating_add(bytes.len() as u64) > MAX_JOURNAL_BYTES {
            return Err(WorkbenchError::LimitExceeded);
        }
        self.journal.write_all(&bytes)?;
        self.journal.sync_all()?;
        apply_event(&mut self.projection, &record)?;
        sync_directory(&self.root)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchModelView {
    pub status: WorkbenchStatus,
    pub node_label: String,
    pub current_candidate_label: Option<String>,
    pub failures: Vec<WorkbenchModelFailure>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchModelFailure {
    pub label: String,
    pub parent_label: Option<String>,
    pub relation: FailureRelation,
    pub route_label: String,
    pub diagnosis: String,
    pub discriminating_check_required: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status", deny_unknown_fields)]
pub enum WorkbenchEvidenceQueryResult {
    Found { records: Vec<WorkbenchEvidenceRef> },
    Unknown { reason: String },
}

/// A model episode can end without ending its durable assignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodingEpisodeDisposition {
    Completed,
    Continue,
    CheckpointAndContinue,
    Rejected,
    OwnerCancelled,
    CannotExecute,
}

#[must_use]
pub fn classify_coding_episode(report: &CodingQualificationReport) -> CodingEpisodeDisposition {
    use CodingQualificationFailure as Failure;

    if report.passed() && report.failure.is_none() {
        return CodingEpisodeDisposition::Completed;
    }
    let Some(failure) = report.failure.as_ref() else {
        return CodingEpisodeDisposition::Continue;
    };
    if report.verifier_status == CodingVerifierStatus::Passed
        && matches!(failure, Failure::ContextBudgetExceeded { .. })
    {
        // A verified candidate whose bounded completion audit cannot fit must
        // fail closed; another coding episode cannot shrink that frozen input.
        return CodingEpisodeDisposition::CannotExecute;
    }
    match failure {
        Failure::ModelTurnBudgetExceeded
        | Failure::ToolCallBudgetExceeded
        | Failure::ContextBudgetExceeded { .. } => CodingEpisodeDisposition::CheckpointAndContinue,
        Failure::PreCompletionAuditAborted { .. } => CodingEpisodeDisposition::Rejected,
        Failure::Cancelled => CodingEpisodeDisposition::OwnerCancelled,
        Failure::OutputLimit
        | Failure::ContradictoryFinishReason
        | Failure::MissingToolProposal
        | Failure::ParallelToolCalls { .. }
        | Failure::ParallelToolCallLimitExceeded { .. }
        | Failure::UnsafeParallelToolCalls { .. }
        | Failure::UnsafeParallelToolCorrectionsExhausted { .. }
        | Failure::DuplicateToolCallId { .. }
        | Failure::UnknownTool { .. }
        | Failure::ToolArgumentsInvalid { .. }
        | Failure::RepeatedFailedToolResult { .. }
        | Failure::RepeatedNonProgressState { .. }
        | Failure::RepairAttemptsExhausted { .. }
        | Failure::VerifierNotPassed { .. }
        | Failure::InvalidFinalContent
        | Failure::FinalTextMismatch => CodingEpisodeDisposition::Continue,
        Failure::InvalidScenario { .. }
        | Failure::Adapter { .. }
        | Failure::AdapterPreflight { .. }
        | Failure::InvalidRequestPreflight { .. }
        | Failure::ResponseRequestMismatch
        | Failure::ResponseModelMismatch
        | Failure::ResponseRoleNotAssistant
        | Failure::InvalidIncompleteToolCall { .. }
        | Failure::RuntimeError
        | Failure::ToolExecution { .. }
        | Failure::ToolResultOversized { .. }
        | Failure::UnrecoverableToolResult { .. }
        | Failure::InvalidRepairProblemObservation
        | Failure::RepairProblemObservationOversized
        | Failure::InvalidPreCompletionCandidate
        | Failure::PreCompletionAuditPacketOversized
        | Failure::InvalidPreCompletionAuditResponse { .. }
        | Failure::SlicedAuditResponseCorrectionsExhausted { .. }
        | Failure::PreCompletionVerificationUnavailable
        | Failure::InvalidPreCompletionVerification
        | Failure::PreCompletionCandidateChanged
        | Failure::ToolDefinitionsChanged { .. }
        | Failure::ProgressUpdateOversized
        | Failure::NonProgressSignatureOversized
        | Failure::ContextCheckpointUnavailable
        | Failure::ContextCheckpointOversized
        | Failure::IncrementalEvidence { .. }
        | Failure::TrajectoryNormalization { .. } => CodingEpisodeDisposition::CannotExecute,
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodingContextRoute {
    Direct,
    AtomicBatch,
    Sliced,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingContextRoutePolicy {
    pub direct_max_files: usize,
    pub direct_max_bytes: usize,
    pub batch_max_files: usize,
    pub batch_max_bytes: usize,
}

impl Default for CodingContextRoutePolicy {
    fn default() -> Self {
        Self {
            direct_max_files: 2,
            direct_max_bytes: 64 * 1024,
            batch_max_files: 16,
            batch_max_bytes: 256 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingChangeProfile {
    pub changed_files: usize,
    pub changed_bytes: usize,
    pub connected: bool,
    pub syntax_supported: bool,
}

pub fn select_coding_context_route(
    profile: CodingChangeProfile,
    policy: CodingContextRoutePolicy,
) -> Result<CodingContextRoute, WorkbenchError> {
    if profile.changed_files == 0
        || policy.direct_max_files == 0
        || policy.direct_max_bytes == 0
        || policy.batch_max_files < policy.direct_max_files
        || policy.batch_max_bytes < policy.direct_max_bytes
    {
        return Err(WorkbenchError::InvalidInput("context route policy"));
    }
    if profile.changed_files <= policy.direct_max_files
        && profile.changed_bytes <= policy.direct_max_bytes
    {
        return Ok(CodingContextRoute::Direct);
    }
    if profile.connected
        && profile.changed_files <= policy.batch_max_files
        && profile.changed_bytes <= policy.batch_max_bytes
    {
        return Ok(CodingContextRoute::AtomicBatch);
    }
    if !profile.syntax_supported {
        return Err(WorkbenchError::UnsupportedSlicedContext);
    }
    Ok(CodingContextRoute::Sliced)
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBoundLogicNote {
    pub ordinal: u64,
    pub candidate_revision_sha256: Sha256Digest,
    pub source_sha256: Sha256Digest,
    pub slice_label: String,
    pub summary: String,
    pub previous_note_sha256: Option<Sha256Digest>,
    pub note_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBoundLogicLedger {
    pub notes: Vec<SourceBoundLogicNote>,
}

impl SourceBoundLogicLedger {
    pub fn append(
        &mut self,
        candidate_revision_sha256: Sha256Digest,
        source_sha256: Sha256Digest,
        slice_label: &str,
        summary: &str,
    ) -> Result<SourceBoundLogicNote, WorkbenchError> {
        validate_text(slice_label, "slice label")?;
        validate_text(summary, "logic note")?;
        require_nonzero(candidate_revision_sha256, "logic candidate")?;
        require_nonzero(source_sha256, "logic source")?;
        if let Some(previous) = self.notes.last()
            && (previous.candidate_revision_sha256 != candidate_revision_sha256
                || previous.source_sha256 != source_sha256)
        {
            return Err(WorkbenchError::StaleSourceLogicNote);
        }
        let previous_note_sha256 = self.notes.last().map(|note| note.note_sha256);
        let ordinal = u64::try_from(self.notes.len())
            .map_err(|_| WorkbenchError::LimitExceeded)?
            .saturating_add(1);
        let note_sha256 = digest_json(&(
            ordinal,
            candidate_revision_sha256,
            source_sha256,
            slice_label,
            summary,
            previous_note_sha256,
        ))?;
        let note = SourceBoundLogicNote {
            ordinal,
            candidate_revision_sha256,
            source_sha256,
            slice_label: slice_label.to_owned(),
            summary: summary.to_owned(),
            previous_note_sha256,
            note_sha256,
        };
        self.notes.push(note.clone());
        Ok(note)
    }
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ValidationCheckKind {
    Format,
    Parse,
    Typecheck,
    Lint,
    Unit,
    Component,
    Integration,
    Build,
    Run,
    Smoke,
    Simulation,
    Synthesis,
    Bitstream,
    FinalVerifier,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationRequirement {
    pub label: String,
    pub affected_paths: Vec<String>,
    pub connected_integration_required: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedValidationCheck {
    pub label: String,
    pub kind: ValidationCheckKind,
    /// Controller-registered key, never a model-authored shell command.
    pub authorized_check_key: String,
    pub covers_requirements: Vec<String>,
    pub exercised_paths: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectValidationProposal {
    pub checks: Vec<ProposedValidationCheck>,
    pub final_verifier_key: String,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedValidationPlan {
    pub proposal: ProjectValidationProposal,
    pub coverage_sha256: Sha256Digest,
}

pub fn admit_validation_plan(
    proposal: ProjectValidationProposal,
    requirements: &[ValidationRequirement],
    authorized_check_keys: &BTreeSet<String>,
) -> Result<AdmittedValidationPlan, WorkbenchError> {
    if proposal.checks.is_empty()
        || proposal.checks.len() > MAX_ITEMS
        || requirements.is_empty()
        || requirements.len() > MAX_ITEMS
    {
        return Err(WorkbenchError::InvalidValidationPlan);
    }
    validate_text(&proposal.rationale, "validation rationale")?;
    validate_text(&proposal.final_verifier_key, "final verifier key")?;
    if !authorized_check_keys.contains(&proposal.final_verifier_key) {
        return Err(WorkbenchError::UnauthorizedValidationCheck);
    }
    let mut requirement_labels = BTreeSet::new();
    for requirement in requirements {
        validate_text(&requirement.label, "requirement label")?;
        validate_path_list(&requirement.affected_paths)?;
        if !requirement_labels.insert(requirement.label.clone()) {
            return Err(WorkbenchError::InvalidValidationPlan);
        }
    }
    let mut check_labels = BTreeSet::new();
    let mut covered = BTreeSet::new();
    let mut integrated = BTreeSet::new();
    let mut has_final_verifier = false;
    for check in &proposal.checks {
        validate_text(&check.label, "check label")?;
        validate_text(&check.authorized_check_key, "authorized check key")?;
        validate_path_list(&check.exercised_paths)?;
        if !check_labels.insert(check.label.clone())
            || !authorized_check_keys.contains(&check.authorized_check_key)
            || check.covers_requirements.is_empty()
        {
            return Err(WorkbenchError::UnauthorizedValidationCheck);
        }
        if check.kind == ValidationCheckKind::FinalVerifier
            && check.authorized_check_key == proposal.final_verifier_key
        {
            has_final_verifier = true;
        }
        for requirement in &check.covers_requirements {
            if !requirement_labels.contains(requirement) {
                return Err(WorkbenchError::InvalidValidationPlan);
            }
            covered.insert(requirement.clone());
            if matches!(
                check.kind,
                ValidationCheckKind::Integration
                    | ValidationCheckKind::Build
                    | ValidationCheckKind::Run
                    | ValidationCheckKind::Smoke
                    | ValidationCheckKind::Simulation
                    | ValidationCheckKind::Synthesis
                    | ValidationCheckKind::Bitstream
                    | ValidationCheckKind::FinalVerifier
            ) {
                let required_paths = requirements
                    .iter()
                    .find(|candidate| candidate.label == *requirement)
                    .map(|candidate| candidate.affected_paths.as_slice())
                    .unwrap_or_default();
                if required_paths.is_empty()
                    || required_paths
                        .iter()
                        .any(|path| check.exercised_paths.contains(path))
                {
                    integrated.insert(requirement.clone());
                }
            }
        }
    }
    if !has_final_verifier
        || covered != requirement_labels
        || requirements.iter().any(|requirement| {
            requirement.connected_integration_required && !integrated.contains(&requirement.label)
        })
    {
        return Err(WorkbenchError::IncompleteValidationCoverage);
    }
    let coverage_sha256 = digest_json(&(&proposal, requirements, authorized_check_keys))?;
    Ok(AdmittedValidationPlan {
        proposal,
        coverage_sha256,
    })
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ModelPortfolioRole {
    MainWorker,
    Research,
    Stress,
    Fallback,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoleAdmission {
    pub role: ModelPortfolioRole,
    pub model_label: String,
    pub artifact_sha256: Sha256Digest,
    pub runtime_sha256: Sha256Digest,
    pub qualification_evidence_sha256: Sha256Digest,
    pub same_machine: bool,
    pub hosted_fallback: bool,
    pub passed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ModelRoleRegistry {
    admitted: BTreeMap<ModelPortfolioRole, ModelRoleAdmission>,
    active_role: Option<ModelPortfolioRole>,
}

impl ModelRoleRegistry {
    pub fn admit(
        &mut self,
        admission: ModelRoleAdmission,
        evidence: &EvidenceStore,
    ) -> Result<(), WorkbenchError> {
        validate_text(&admission.model_label, "model label")?;
        if !admission.passed || !admission.same_machine || admission.hosted_fallback {
            return Err(WorkbenchError::ModelRoleNotQualified);
        }
        require_nonzero(admission.artifact_sha256, "model artifact")?;
        require_nonzero(admission.runtime_sha256, "model runtime")?;
        require_nonzero(
            admission.qualification_evidence_sha256,
            "model qualification evidence",
        )?;
        evidence
            .verify(admission.qualification_evidence_sha256)
            .map_err(|_| WorkbenchError::ModelRoleNotQualified)?;
        if self.admitted.contains_key(&admission.role) {
            return Err(WorkbenchError::StaleRevision);
        }
        self.admitted.insert(admission.role, admission);
        Ok(())
    }

    pub fn dispatch(
        &mut self,
        role: ModelPortfolioRole,
    ) -> Result<&ModelRoleAdmission, WorkbenchError> {
        if self.active_role.is_some() {
            return Err(WorkbenchError::ConcurrentModelAssignment);
        }
        let admission = self
            .admitted
            .get(&role)
            .ok_or(WorkbenchError::ModelRoleNotQualified)?;
        self.active_role = Some(role);
        Ok(admission)
    }

    pub fn settle(&mut self, role: ModelPortfolioRole) -> Result<(), WorkbenchError> {
        if self.active_role != Some(role) {
            return Err(WorkbenchError::StaleRevision);
        }
        self.active_role = None;
        Ok(())
    }
}

fn validate_definition_draft(draft: &WorkbenchDefinitionDraft) -> Result<(), WorkbenchError> {
    if !draft.workbench_id.is_v7()
        || !draft.task_id.is_v7()
        || !draft.goal_id.is_v7()
        || !draft.plan_id.is_v7()
        || !draft.node_id.is_v7()
        || draft.plan_revision == 0
        || draft.node_attempt_count == 0
        || draft.created_at_ms < 0
    {
        return Err(WorkbenchError::InvalidInput("workbench definition"));
    }
    validate_text(&draft.node_label, "node label")?;
    validate_text(&draft.workspace_revision, "workspace revision")?;
    for (digest, name) in [
        (draft.goal_integrity_sha256, "goal integrity"),
        (draft.plan_integrity_sha256, "plan integrity"),
        (draft.source_snapshot_sha256, "source snapshot"),
        (draft.owner_approval_sha256, "owner approval"),
        (draft.material_scope_sha256, "material scope"),
        (draft.architecture_sha256, "architecture"),
        (draft.dependencies_sha256, "dependencies"),
        (draft.acceptance_sha256, "acceptance"),
        (draft.verifier_identity_sha256, "verifier identity"),
    ] {
        require_nonzero(digest, name)?;
    }
    Ok(())
}

fn definition(draft: WorkbenchDefinitionDraft) -> Result<WorkbenchDefinition, WorkbenchError> {
    let mut value = WorkbenchDefinition {
        version: WORKBENCH_VERSION,
        workbench_id: draft.workbench_id,
        task_id: draft.task_id,
        goal_id: draft.goal_id,
        goal_integrity_sha256: draft.goal_integrity_sha256,
        plan_id: draft.plan_id,
        plan_revision: draft.plan_revision,
        plan_integrity_sha256: draft.plan_integrity_sha256,
        node_id: draft.node_id,
        node_attempt_count: draft.node_attempt_count,
        node_label: draft.node_label,
        workspace_revision: draft.workspace_revision,
        source_snapshot_sha256: draft.source_snapshot_sha256,
        owner_approval_sha256: draft.owner_approval_sha256,
        material_scope_sha256: draft.material_scope_sha256,
        architecture_sha256: draft.architecture_sha256,
        dependencies_sha256: draft.dependencies_sha256,
        acceptance_sha256: draft.acceptance_sha256,
        verifier_identity_sha256: draft.verifier_identity_sha256,
        created_at_ms: draft.created_at_ms,
        integrity_sha256: zero_digest(),
    };
    value.integrity_sha256 = digest_json(&value)?;
    Ok(value)
}

fn validate_failure_draft(
    draft: &WorkbenchFailureObservationDraft,
    prior: &[WorkbenchFailureObservation],
) -> Result<(), WorkbenchError> {
    if !draft.observation_id.is_v7() || draft.observed_at_ms < 0 {
        return Err(WorkbenchError::InvalidFailureObservation);
    }
    validate_text(&draft.route_label, "failure route")?;
    validate_text(&draft.diagnosis, "failure diagnosis")?;
    require_nonzero(draft.candidate_revision_sha256, "failure candidate")?;
    require_nonzero(draft.evidence_sha256, "failure evidence")?;
    if prior
        .iter()
        .any(|observation| observation.observation_id == draft.observation_id)
    {
        return Err(WorkbenchError::StaleRevision);
    }
    match (draft.parent_observation_id, draft.relation) {
        (None, FailureRelation::Independent) => {}
        (Some(parent), _)
            if prior
                .iter()
                .any(|observation| observation.observation_id == parent) => {}
        _ => return Err(WorkbenchError::InvalidFailureObservation),
    }
    if draft.relation == FailureRelation::Unknown && draft.discriminating_check_sha256.is_none() {
        return Err(WorkbenchError::DiscriminatingCheckRequired);
    }
    if let Some(digest) = draft.discriminating_check_sha256 {
        require_nonzero(digest, "discriminating check")?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_transition(
    definition: &WorkbenchDefinition,
    projection: &WorkbenchProjection,
    event: &WorkbenchEvent,
) -> Result<(), WorkbenchError> {
    let occurred_at_ms = event_time(event);
    require_time(occurred_at_ms, definition.created_at_ms)?;
    if projection
        .last_occurred_at_ms
        .is_some_and(|previous| occurred_at_ms < previous)
    {
        return Err(WorkbenchError::StaleRevision);
    }
    let terminal = matches!(
        projection.status,
        WorkbenchStatus::Completed | WorkbenchStatus::Rejected | WorkbenchStatus::CannotExecute
    );
    if terminal {
        return Err(WorkbenchError::TerminalWorkbench);
    }
    match event {
        WorkbenchEvent::Started { occurred_at_ms } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            if projection.status != WorkbenchStatus::Ready {
                return Err(WorkbenchError::IllegalTransition);
            }
        }
        WorkbenchEvent::EvidenceRecorded { evidence } => {
            require_time(evidence.recorded_at_ms, definition.created_at_ms)?;
            validate_text(&evidence.label, "evidence label")?;
            require_nonzero(evidence.evidence_sha256, "evidence")?;
            if evidence.grants_authority {
                return Err(WorkbenchError::EvidenceCannotAuthorize);
            }
        }
        WorkbenchEvent::FailureObserved { observation } => {
            validate_failure_draft(
                &WorkbenchFailureObservationDraft {
                    observation_id: observation.observation_id,
                    parent_observation_id: observation.parent_observation_id,
                    relation: observation.relation,
                    candidate_revision_sha256: observation.candidate_revision_sha256,
                    route_label: observation.route_label.clone(),
                    diagnosis: observation.diagnosis.clone(),
                    evidence_sha256: observation.evidence_sha256,
                    discriminating_check_sha256: observation.discriminating_check_sha256,
                    observed_at_ms: observation.observed_at_ms,
                },
                &projection.failures,
            )?;
            if observation.ordinal
                != u64::try_from(projection.failures.len())
                    .map_err(|_| WorkbenchError::LimitExceeded)?
                    .saturating_add(1)
            {
                return Err(WorkbenchError::IntegrityMismatch);
            }
            let mut copy = observation.clone();
            copy.integrity_sha256 = zero_digest();
            if digest_json(&copy)? != observation.integrity_sha256 {
                return Err(WorkbenchError::IntegrityMismatch);
            }
        }
        WorkbenchEvent::RouteReplanned {
            prior_route_label,
            new_route_label,
            rationale_sha256,
            occurred_at_ms,
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            validate_text(prior_route_label, "prior route")?;
            validate_text(new_route_label, "new route")?;
            require_nonzero(*rationale_sha256, "route rationale")?;
            if prior_route_label == new_route_label
                || !matches!(
                    projection.status,
                    WorkbenchStatus::Working | WorkbenchStatus::Checkpointed
                )
            {
                return Err(WorkbenchError::IllegalTransition);
            }
        }
        WorkbenchEvent::Checkpointed {
            checkpoint_sha256,
            reason,
            occurred_at_ms,
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            require_nonzero(*checkpoint_sha256, "checkpoint")?;
            validate_text(reason, "checkpoint reason")?;
            if !matches!(
                projection.status,
                WorkbenchStatus::Working | WorkbenchStatus::Qualifying
            ) {
                return Err(WorkbenchError::IllegalTransition);
            }
        }
        WorkbenchEvent::Resumed {
            checkpoint_sha256,
            occurred_at_ms,
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            if projection.status != WorkbenchStatus::Checkpointed
                || projection.last_checkpoint_sha256 != Some(*checkpoint_sha256)
            {
                return Err(WorkbenchError::StaleRevision);
            }
        }
        WorkbenchEvent::Submitted {
            candidate_revision_sha256,
            requirements_sha256,
            artifact_diff_sha256,
            unresolved_observations_sha256,
            deterministic_checks_sha256,
            occurred_at_ms,
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            if projection.status != WorkbenchStatus::Working {
                return Err(WorkbenchError::IllegalTransition);
            }
            for (digest, name) in [
                (*candidate_revision_sha256, "candidate"),
                (*requirements_sha256, "requirements"),
                (*artifact_diff_sha256, "artifact diff"),
                (*unresolved_observations_sha256, "unresolved observations"),
                (*deterministic_checks_sha256, "deterministic checks"),
            ] {
                require_nonzero(digest, name)?;
            }
        }
        WorkbenchEvent::QualificationSettled {
            candidate_revision_sha256,
            evidence_sha256,
            occurred_at_ms,
            ..
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            require_nonzero(*evidence_sha256, "qualification evidence")?;
            if projection.status != WorkbenchStatus::Submitted
                || projection.candidate_revision_sha256 != Some(*candidate_revision_sha256)
            {
                return Err(WorkbenchError::CandidateChanged);
            }
        }
        WorkbenchEvent::AuditSettled {
            candidate_revision_sha256,
            result_sha256,
            occurred_at_ms,
            ..
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            require_nonzero(*result_sha256, "audit result")?;
            if projection.status != WorkbenchStatus::Auditing
                || projection.candidate_revision_sha256 != Some(*candidate_revision_sha256)
                || projection
                    .audit_by_candidate
                    .contains_key(candidate_revision_sha256)
            {
                return Err(WorkbenchError::AuditAlreadyGenerated);
            }
        }
        WorkbenchEvent::VerificationSettled {
            candidate_revision_sha256,
            verifier_identity_sha256,
            evidence_sha256,
            occurred_at_ms,
            ..
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            require_nonzero(*evidence_sha256, "verification evidence")?;
            if projection.status != WorkbenchStatus::Verifying
                || projection.candidate_revision_sha256 != Some(*candidate_revision_sha256)
                || *verifier_identity_sha256 != definition.verifier_identity_sha256
            {
                return Err(WorkbenchError::CandidateChanged);
            }
        }
        WorkbenchEvent::Rejected {
            reason,
            occurred_at_ms,
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            validate_text(reason, "rejection reason")?;
            if !matches!(
                projection.status,
                WorkbenchStatus::Working
                    | WorkbenchStatus::Checkpointed
                    | WorkbenchStatus::Auditing
            ) {
                return Err(WorkbenchError::IllegalTransition);
            }
        }
        WorkbenchEvent::CannotExecute {
            boundary,
            evidence_sha256,
            occurred_at_ms,
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            validate_text(boundary, "cannot-execute boundary")?;
            require_nonzero(*evidence_sha256, "cannot-execute evidence")?;
        }
        WorkbenchEvent::OwnerPromotionRecorded {
            owner_approval_sha256,
            promoted_artifact_sha256,
            occurred_at_ms,
        } => {
            require_time(*occurred_at_ms, definition.created_at_ms)?;
            require_nonzero(*owner_approval_sha256, "promotion approval")?;
            require_nonzero(*promoted_artifact_sha256, "promoted artifact")?;
            if projection.status != WorkbenchStatus::AwaitingOwnerPromotion {
                return Err(WorkbenchError::PromotionNotAuthorized);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // One deterministic reducer keeps journal replay reviewable.
fn apply_event(
    projection: &mut WorkbenchProjection,
    record: &WorkbenchEventRecord,
) -> Result<(), WorkbenchError> {
    if record.version != WORKBENCH_VERSION
        || record.sequence != projection.records.saturating_add(1)
        || record.previous_record_sha256 != projection.last_record_sha256
    {
        return Err(WorkbenchError::IntegrityMismatch);
    }
    match &record.event {
        WorkbenchEvent::Started { .. } | WorkbenchEvent::Resumed { .. } => {
            projection.status = WorkbenchStatus::Working;
        }
        WorkbenchEvent::EvidenceRecorded { evidence } => {
            projection.evidence.push(evidence.clone());
        }
        WorkbenchEvent::FailureObserved { observation } => {
            projection.failures.push(observation.clone());
            projection.status = WorkbenchStatus::Working;
        }
        WorkbenchEvent::RouteReplanned {
            prior_route_label,
            new_route_label,
            rationale_sha256,
            occurred_at_ms,
        } => {
            projection.replans.push(WorkbenchRouteReplan {
                prior_route_label: prior_route_label.clone(),
                new_route_label: new_route_label.clone(),
                rationale_sha256: *rationale_sha256,
                occurred_at_ms: *occurred_at_ms,
            });
            projection.status = WorkbenchStatus::Working;
        }
        WorkbenchEvent::Checkpointed {
            checkpoint_sha256, ..
        } => {
            projection.status = WorkbenchStatus::Checkpointed;
            projection.last_checkpoint_sha256 = Some(*checkpoint_sha256);
        }
        WorkbenchEvent::Submitted {
            candidate_revision_sha256,
            requirements_sha256,
            artifact_diff_sha256,
            unresolved_observations_sha256,
            deterministic_checks_sha256,
            ..
        } => {
            projection.status = WorkbenchStatus::Submitted;
            projection.candidate_revision_sha256 = Some(*candidate_revision_sha256);
            projection.submitted_requirements_sha256 = Some(*requirements_sha256);
            projection.submitted_artifact_diff_sha256 = Some(*artifact_diff_sha256);
            projection.submitted_unresolved_sha256 = Some(*unresolved_observations_sha256);
            projection.submitted_checks_sha256 = Some(*deterministic_checks_sha256);
            projection.qualification_passed = false;
            projection.qualification_evidence_sha256 = None;
        }
        WorkbenchEvent::QualificationSettled {
            passed,
            evidence_sha256,
            ..
        } => {
            projection.qualification_passed = *passed;
            projection.qualification_evidence_sha256 = Some(*evidence_sha256);
            projection.status = if *passed {
                WorkbenchStatus::Auditing
            } else {
                WorkbenchStatus::Working
            };
        }
        WorkbenchEvent::AuditSettled {
            candidate_revision_sha256,
            disposition,
            result_sha256,
            ..
        } => {
            projection
                .audit_by_candidate
                .insert(*candidate_revision_sha256, *result_sha256);
            projection.status = match disposition {
                WorkbenchAuditDisposition::NoIssueFound => WorkbenchStatus::Verifying,
                WorkbenchAuditDisposition::RepairRequired => WorkbenchStatus::Working,
                WorkbenchAuditDisposition::Abort => WorkbenchStatus::Rejected,
            };
        }
        WorkbenchEvent::VerificationSettled { passed, .. } => {
            projection.status = if *passed {
                WorkbenchStatus::AwaitingOwnerPromotion
            } else {
                WorkbenchStatus::Working
            };
        }
        WorkbenchEvent::Rejected {
            reason,
            occurred_at_ms,
        } => {
            projection.terminal_outcome = Some(WorkbenchTerminalOutcome::Rejected {
                reason: reason.clone(),
                occurred_at_ms: *occurred_at_ms,
            });
            projection.status = WorkbenchStatus::Rejected;
        }
        WorkbenchEvent::CannotExecute {
            boundary,
            evidence_sha256,
            occurred_at_ms,
        } => {
            projection.evidence.push(WorkbenchEvidenceRef {
                class: WorkbenchEvidenceClass::Failure,
                label: "cannot-execute boundary".to_owned(),
                evidence_sha256: *evidence_sha256,
                grants_authority: false,
                recorded_at_ms: *occurred_at_ms,
            });
            projection.terminal_outcome = Some(WorkbenchTerminalOutcome::CannotExecute {
                boundary: boundary.clone(),
                evidence_sha256: *evidence_sha256,
                occurred_at_ms: *occurred_at_ms,
            });
            projection.status = WorkbenchStatus::CannotExecute;
        }
        WorkbenchEvent::OwnerPromotionRecorded {
            owner_approval_sha256,
            promoted_artifact_sha256,
            occurred_at_ms,
        } => {
            projection.promotion = Some(WorkbenchPromotionPin {
                owner_approval_sha256: *owner_approval_sha256,
                promoted_artifact_sha256: *promoted_artifact_sha256,
                occurred_at_ms: *occurred_at_ms,
            });
            projection.status = WorkbenchStatus::Completed;
        }
    }
    projection.records = record.sequence;
    projection.last_record_sha256 = Some(record.record_sha256);
    projection.last_occurred_at_ms = Some(event_time(&record.event));
    Ok(())
}

const fn event_time(event: &WorkbenchEvent) -> i64 {
    match event {
        WorkbenchEvent::Started { occurred_at_ms }
        | WorkbenchEvent::RouteReplanned { occurred_at_ms, .. }
        | WorkbenchEvent::Checkpointed { occurred_at_ms, .. }
        | WorkbenchEvent::Resumed { occurred_at_ms, .. }
        | WorkbenchEvent::Submitted { occurred_at_ms, .. }
        | WorkbenchEvent::QualificationSettled { occurred_at_ms, .. }
        | WorkbenchEvent::AuditSettled { occurred_at_ms, .. }
        | WorkbenchEvent::VerificationSettled { occurred_at_ms, .. }
        | WorkbenchEvent::Rejected { occurred_at_ms, .. }
        | WorkbenchEvent::CannotExecute { occurred_at_ms, .. }
        | WorkbenchEvent::OwnerPromotionRecorded { occurred_at_ms, .. } => *occurred_at_ms,
        WorkbenchEvent::EvidenceRecorded { evidence } => evidence.recorded_at_ms,
        WorkbenchEvent::FailureObserved { observation } => observation.observed_at_ms,
    }
}

fn load_definition(root: &Path) -> Result<WorkbenchDefinition, WorkbenchError> {
    let path = root.join(DEFINITION_FILE);
    validate_private_file(&path)?;
    let bytes = fs::read(path)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(WorkbenchError::RecordTooLarge);
    }
    let definition: WorkbenchDefinition = serde_json::from_slice(&bytes)?;
    if definition.version != WORKBENCH_VERSION {
        return Err(WorkbenchError::IntegrityMismatch);
    }
    let mut copy = definition.clone();
    copy.integrity_sha256 = zero_digest();
    if digest_json(&copy)? != definition.integrity_sha256 {
        return Err(WorkbenchError::IntegrityMismatch);
    }
    Ok(definition)
}

fn load_events(
    root: &Path,
    definition: &WorkbenchDefinition,
) -> Result<WorkbenchProjection, WorkbenchError> {
    let path = root.join(EVENTS_FILE);
    validate_private_file(&path)?;
    if fs::metadata(&path)?.len() > MAX_JOURNAL_BYTES {
        return Err(WorkbenchError::LimitExceeded);
    }
    let mut projection = WorkbenchProjection::default();
    for line in BufReader::new(File::open(path)?).lines() {
        let line = line?;
        if line.is_empty() || line.len() > MAX_RECORD_BYTES {
            return Err(WorkbenchError::IntegrityMismatch);
        }
        let record: WorkbenchEventRecord = serde_json::from_str(&line)?;
        let expected = digest_json(&WorkbenchEventIdentity {
            version: record.version,
            sequence: record.sequence,
            previous_record_sha256: record.previous_record_sha256,
            event: &record.event,
        })?;
        if expected != record.record_sha256 {
            return Err(WorkbenchError::IntegrityMismatch);
        }
        validate_transition(definition, &projection, &record.event)?;
        apply_event(&mut projection, &record)?;
    }
    Ok(projection)
}

fn validate_private_directory(path: &Path) -> Result<(), WorkbenchError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() || !private_fs::is_private(path)? {
        return Err(WorkbenchError::UnsafeStateObject);
    }
    Ok(())
}

fn validate_private_file(path: &Path) -> Result<(), WorkbenchError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || !private_fs::is_private(path)? {
        return Err(WorkbenchError::UnsafeStateObject);
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), WorkbenchError> {
    private_fs::sync_directory(path)?;
    Ok(())
}

fn validate_text(value: &str, name: &'static str) -> Result<(), WorkbenchError> {
    if value.trim().is_empty() || value.len() > MAX_TEXT_BYTES || value.contains('\0') {
        return Err(WorkbenchError::InvalidInput(name));
    }
    Ok(())
}

fn validate_path_list(paths: &[String]) -> Result<(), WorkbenchError> {
    if paths.len() > MAX_ITEMS {
        return Err(WorkbenchError::LimitExceeded);
    }
    for path in paths {
        // The exact token denotes the candidate root, never a filesystem escape.
        if path == "." {
            continue;
        }
        if path.is_empty()
            || path.len() > 4_096
            || path.starts_with('/')
            || path.contains('\0')
            || path.contains('\\')
            || path
                .split('/')
                .any(|component| component.is_empty() || matches!(component, "." | ".."))
        {
            return Err(WorkbenchError::InvalidInput("validation path"));
        }
    }
    Ok(())
}

fn require_nonzero(value: Sha256Digest, name: &'static str) -> Result<(), WorkbenchError> {
    if value == zero_digest() {
        return Err(WorkbenchError::InvalidInput(name));
    }
    Ok(())
}

fn require_time(value: i64, minimum: i64) -> Result<(), WorkbenchError> {
    if value < minimum {
        return Err(WorkbenchError::InvalidInput("event time"));
    }
    Ok(())
}

fn digest_json<T: Serialize>(value: &T) -> Result<Sha256Digest, WorkbenchError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum WorkbenchError {
    #[error("invalid workbench input: {0}")]
    InvalidInput(&'static str),
    #[error("workbench state transition is not legal")]
    IllegalTransition,
    #[error("workbench is terminal")]
    TerminalWorkbench,
    #[error("workbench record or replay integrity differs")]
    IntegrityMismatch,
    #[error("workbench state object is not an owner-private regular object")]
    UnsafeStateObject,
    #[error("workbench record exceeds its hard bound")]
    RecordTooLarge,
    #[error("workbench hard bound was exceeded")]
    LimitExceeded,
    #[error("failure observation is invalid")]
    InvalidFailureObservation,
    #[error("an ambiguous failure requires a discriminating check")]
    DiscriminatingCheckRequired,
    #[error("candidate identity changed across a completion boundary")]
    CandidateChanged,
    #[error("the exact candidate already consumed its one audit generation")]
    AuditAlreadyGenerated,
    #[error("evidence cannot grant authority")]
    EvidenceCannotAuthorize,
    #[error("owner promotion was not authorized")]
    PromotionNotAuthorized,
    #[error("sliced context requires a supported syntax parser")]
    UnsupportedSlicedContext,
    #[error("logic note is bound to a different source revision")]
    StaleSourceLogicNote,
    #[error("validation proposal is invalid")]
    InvalidValidationPlan,
    #[error("validation proposal references an unauthorized check")]
    UnauthorizedValidationCheck,
    #[error("validation proposal does not cover every required integration path")]
    IncompleteValidationCoverage,
    #[error("model role lacks exact local qualification evidence")]
    ModelRoleNotQualified,
    #[error("only one model assignment may be active")]
    ConcurrentModelAssignment,
    #[error("record replay or state revision is stale")]
    StaleRevision,
    #[error("workbench I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("workbench JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}
