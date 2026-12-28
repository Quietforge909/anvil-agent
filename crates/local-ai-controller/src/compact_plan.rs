//! Compact, integrity-bound coding-plan state for checkpoint and resume views.
//!
//! This state is advisory. It cannot grant a tool, constrain repository scope,
//! authorize completion, or replace controller-owned verification evidence.

use local_ai_core::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const MAX_COMPACT_PLAN_STEPS: usize = 12;
pub const MIN_COMPACT_PLAN_STEPS: usize = 1;
pub const MAX_STRATEGIC_PLAN_STAGES: usize = 7;
pub const MAX_COMPACT_PLAN_VIEW_BYTES: usize = 8 * 1024;
pub const MAX_CODING_HANDOFF_NOTE_BYTES: usize = 512;
pub const MAX_COMPACT_PLAN_STEP_ID_BYTES: usize = 32;
pub const MAX_COMPACT_PLAN_TOOL_ROUTE: usize = 2;
pub const MAX_COMPACT_PLAN_TOOL_NAME_BYTES: usize = 96;
pub const MAX_COMPACT_PLAN_PASSED_CHECKS: usize = 8;
pub const MAX_COMPACT_PLAN_CHECK_LABEL_BYTES: usize = 160;
pub const COMPACT_PLAN_STEP_ID_PATTERN: &str = r"^[a-z][a-z0-9_]*$";

const STATE_SCHEMA_VERSION: u16 = 1;
// Keep plan prose compact, but leave enough tolerance that a useful sentence
// does not fail solely for crossing the former 256-byte boundary by a word or
// two. The complete model-facing plan remains independently capped by
// MAX_COMPACT_PLAN_VIEW_BYTES.
const MAX_OBJECTIVE_BYTES: usize = 384;
const MAX_EXPECTED_ARTIFACTS: usize = 16;
const MAX_ARTIFACT_PATH_BYTES: usize = 256;
const MAX_ACTION_BYTES: usize = 96;
const MAX_RESULT_BYTES: usize = 96;
const MAX_NEXT_ACTION_BYTES: usize = 192;
const MAX_BLOCKER_BYTES: usize = 96;

pub const MAX_COMPACT_PLAN_OBJECTIVE_BYTES: usize = MAX_OBJECTIVE_BYTES;
pub const MAX_COMPACT_PLAN_EXPECTED_ARTIFACTS: usize = MAX_EXPECTED_ARTIFACTS;
pub const MAX_COMPACT_PLAN_ARTIFACT_PATH_BYTES: usize = MAX_ARTIFACT_PATH_BYTES;
pub const MAX_COMPACT_PLAN_NEXT_ACTION_BYTES: usize = MAX_NEXT_ACTION_BYTES;
pub const MAX_COMPACT_PLAN_BLOCKER_BYTES: usize = MAX_BLOCKER_BYTES;

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactPlanStepPhase {
    Pending,
    InProgress,
    /// A non-mutating execution step finished with controller-observed work.
    Completed,
    Implemented,
    Blocked,
    Rejected,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactPlanArtifactState {
    Absent,
    Partial,
    Present,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactPlanVerificationStatus {
    NotRun,
    Failed,
    Passed,
    Stale,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactPlanWorkerStatus {
    Running,
    Interrupted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodingStepDisplayStatus {
    Pending,
    InProgress,
    Completed,
    PartiallyImplemented,
    ImplementedUnverified,
    Verified,
    Interrupted,
    Blocked,
    Rejected,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategicPlanStagePhase {
    Pending,
    InProgress,
    Completed,
    Blocked,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StrategicPlanStageDraft {
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_STEP_ID_BYTES),
        regex(pattern = COMPACT_PLAN_STEP_ID_PATTERN),
        description = "Stable strategic stage ID matching ^[a-z][a-z0-9_]*$."
    )]
    pub stable_id: String,
    #[schemars(length(min = 1, max = MAX_COMPACT_PLAN_OBJECTIVE_BYTES))]
    pub objective: String,
    #[schemars(length(min = 1, max = MAX_COMPACT_PLAN_OBJECTIVE_BYTES))]
    pub acceptance_criterion: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StrategicPlanStage {
    pub stable_id: String,
    pub objective: String,
    pub acceptance_criterion: String,
    pub phase: StrategicPlanStagePhase,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StrategicPlanView {
    pub active_stage_id: String,
    pub stages: Vec<StrategicPlanStage>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactCodingPlanStepDraft {
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_STEP_ID_BYTES),
        regex(pattern = COMPACT_PLAN_STEP_ID_PATTERN),
        description = "Stable step ID: 1-32 ASCII characters matching ^[a-z][a-z0-9_]*$. Start with a lowercase letter and use underscores, never hyphens, between words."
    )]
    pub stable_id: String,
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_OBJECTIVE_BYTES),
        description = "Compact single-line objective; surrounding whitespace is normalized by the controller; maximum 384 UTF-8 bytes."
    )]
    pub objective: String,
    #[schemars(
        length(max = MAX_COMPACT_PLAN_EXPECTED_ARTIFACTS),
        inner(length(min = 1, max = MAX_COMPACT_PLAN_ARTIFACT_PATH_BYTES)),
        description = "Concrete repository-relative file paths. Each value must name a file, not a directory: no trailing slash, absolute path, backslash, empty component, '.' component, or '..' component."
    )]
    pub expected_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_TOOL_ROUTE),
        inner(length(min = 1, max = MAX_COMPACT_PLAN_TOOL_NAME_BYTES)),
        description = "For model-authored plan.set, supply one or two compact areas: inspect, code, run, research, browser, git, docs, secrets, artifacts; an exact currently exposed action is accepted for compatibility and normalized to its area. The platform retains areas and asks the model for a compact work.select outcome when the step becomes active, then dynamically loads at most three qualified state-applicable actions. This grants no execution authority."
    )]
    pub tool_route: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactCodingPlanStep {
    pub stable_id: String,
    pub objective: String,
    pub expected_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_route: Vec<String>,
    pub phase: CompactPlanStepPhase,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub action_observed: bool,
    pub mutation_observed: bool,
    pub baseline_artifacts: BTreeMap<String, Option<Sha256Digest>>,
    /// Distinct controller-settled checks which passed while this execution
    /// step was active. These are compact progress receipts, not independent
    /// verification and not authority to complete the plan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passed_checks: Vec<CompactPlanPassedCheck>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactPlanPassedCheck {
    pub identity_sha256: Sha256Digest,
    pub label: String,
    pub result: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactPlanCheckObservation {
    pub identity_sha256: Sha256Digest,
    pub label: String,
    pub passed: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactPlanActionEffect {
    Inspection,
    Mutation,
    Check,
    Other,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactPlanVerification {
    pub workspace_revision: Sha256Digest,
    pub passed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingHandoffNote {
    pub step_id: String,
    pub status: CodingStepDisplayStatus,
    pub last_action: String,
    pub result: String,
    pub next_action: String,
    pub blocker: Option<String>,
}

impl CodingHandoffNote {
    /// Validate the exact model-facing fixed form and its canonical JSON size.
    pub fn validate(&self) -> Result<(), CompactCodingPlanError> {
        validate_step_id(&self.step_id)?;
        validate_line(&self.last_action, MAX_ACTION_BYTES, "last action")?;
        validate_line(&self.result, MAX_RESULT_BYTES, "result")?;
        validate_line(&self.next_action, MAX_NEXT_ACTION_BYTES, "next action")?;
        if self.next_action == "none"
            && !matches!(
                self.status,
                CodingStepDisplayStatus::Completed
                    | CodingStepDisplayStatus::Verified
                    | CodingStepDisplayStatus::Rejected
            )
        {
            return Err(CompactCodingPlanError::NextActionRequired);
        }
        if self.status == CodingStepDisplayStatus::Blocked && self.blocker.is_none() {
            return Err(CompactCodingPlanError::BlockerRequired);
        }
        if !matches!(
            self.status,
            CodingStepDisplayStatus::Blocked | CodingStepDisplayStatus::Interrupted
        ) && self.blocker.is_some()
        {
            return Err(CompactCodingPlanError::UnexpectedBlocker);
        }
        if let Some(blocker) = &self.blocker {
            validate_line(blocker, MAX_BLOCKER_BYTES, "blocker")?;
        }
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_CODING_HANDOFF_NOTE_BYTES {
            return Err(CompactCodingPlanError::HandoffNoteOversized {
                actual: bytes.len(),
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactCodingPlanFacts {
    pub workspace_revision: Sha256Digest,
    pub artifacts: BTreeMap<String, Sha256Digest>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactCodingPlanStepView {
    pub stable_id: String,
    pub objective: String,
    pub status: CodingStepDisplayStatus,
    pub resume_status: Option<CodingStepDisplayStatus>,
    pub artifact_state: CompactPlanArtifactState,
    pub verification_status: CompactPlanVerificationStatus,
    pub expected_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_route: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactCodingPlanView {
    pub schema: String,
    pub revision: u64,
    pub worker_status: CompactPlanWorkerStatus,
    pub active_step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<StrategicPlanView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_stage_id: Option<String>,
    pub steps: Vec<CompactCodingPlanStepView>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactCodingPlan {
    pub schema_version: u16,
    pub task_sha256: Sha256Digest,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strategic_stages: Vec<StrategicPlanStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_strategic_stage_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_strategic_stage_id: Option<String>,
    pub steps: Vec<CompactCodingPlanStep>,
    pub active_step_id: Option<String>,
    pub next_action: Option<String>,
    pub blocker: Option<String>,
    pub last_action: Option<String>,
    pub last_result: Option<String>,
    pub worker_status: CompactPlanWorkerStatus,
    pub last_verification: Option<CompactPlanVerification>,
    pub integrity_sha256: Sha256Digest,
}

impl CompactCodingPlan {
    #[must_use]
    pub fn new(task_sha256: Sha256Digest) -> Self {
        let mut state = Self {
            schema_version: STATE_SCHEMA_VERSION,
            task_sha256,
            revision: 0,
            strategic_stages: Vec::new(),
            active_strategic_stage_id: None,
            execution_strategic_stage_id: None,
            steps: Vec::new(),
            active_step_id: None,
            next_action: None,
            blocker: None,
            last_action: None,
            last_result: None,
            worker_status: CompactPlanWorkerStatus::Running,
            last_verification: None,
            integrity_sha256: zero_digest(),
        };
        state.reseal().expect("empty compact plan is valid");
        state
    }

    /// Restore a serialized state and reject schema or integrity drift.
    pub fn from_json(bytes: &[u8]) -> Result<Self, CompactCodingPlanError> {
        let state: Self = serde_json::from_slice(bytes)?;
        state.verify_integrity()?;
        Ok(state)
    }

    /// Return pretty JSON after revalidating the complete state.
    pub fn to_json(&self) -> Result<Vec<u8>, CompactCodingPlanError> {
        self.verify_integrity()?;
        Ok(serde_json::to_vec_pretty(self)?)
    }

    /// Verify the schema, invariants, and self digest.
    pub fn verify_integrity(&self) -> Result<(), CompactCodingPlanError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(CompactCodingPlanError::UnsupportedSchema {
                actual: self.schema_version,
            });
        }
        self.validate_state()?;
        let expected = self.compute_integrity()?;
        if self.integrity_sha256 != expected {
            return Err(CompactCodingPlanError::IntegrityMismatch);
        }
        Ok(())
    }

    /// Retain the model's bounded project-level stages before it creates an
    /// execution window.  Strategic stages intentionally carry no tools or
    /// file paths: those belong to the active execution plan.
    pub fn set_strategy(
        &mut self,
        drafts: Vec<StrategicPlanStageDraft>,
        active_stage_id: String,
    ) -> Result<(), CompactCodingPlanError> {
        if !self.strategic_stages.is_empty() || !self.steps.is_empty() {
            return Err(CompactCodingPlanError::StrategyAlreadySet);
        }
        validate_strategic_drafts(&drafts)?;
        validate_step_id(&active_stage_id)?;
        if !drafts
            .iter()
            .any(|stage| stage.stable_id == active_stage_id)
        {
            return Err(CompactCodingPlanError::UnknownStrategicStage {
                stable_id: active_stage_id,
            });
        }
        let mut next = self.clone();
        next.revision = next_revision(next.revision)?;
        next.strategic_stages = drafts
            .into_iter()
            .map(|stage| StrategicPlanStage {
                phase: if stage.stable_id == active_stage_id {
                    StrategicPlanStagePhase::InProgress
                } else {
                    StrategicPlanStagePhase::Pending
                },
                stable_id: stage.stable_id,
                objective: stage.objective,
                acceptance_criterion: stage.acceptance_criterion,
            })
            .collect();
        next.active_strategic_stage_id = Some(active_stage_id);
        next.reseal()?;
        *self = next;
        Ok(())
    }

    pub fn set_strategy_owner_monitored(
        &mut self,
        drafts: Vec<StrategicPlanStageDraft>,
        active_stage_id: String,
    ) -> Result<(), CompactCodingPlanError> {
        let mut next = self.clone();
        next.strategic_stages.clear();
        next.active_strategic_stage_id = None;
        next.execution_strategic_stage_id = None;
        next.steps.clear();
        next.active_step_id = None;
        next.next_action = None;
        next.blocker = None;
        next.last_verification = None;
        next.set_strategy(drafts, active_stage_id)?;
        *self = next;
        Ok(())
    }

    /// Close one strategic stage only after its execution window has settled,
    /// then clear that window so the next turn must create a fresh bounded
    /// plan for the selected next stage.
    pub fn advance_strategy(
        &mut self,
        completed_stage_id: &str,
        next_active_stage_id: &str,
    ) -> Result<(), CompactCodingPlanError> {
        self.advance_strategy_with_monitoring(completed_stage_id, next_active_stage_id, false)
    }

    /// Record a model's stage declaration without requiring execution evidence.
    /// This never manufactures verification or successful check receipts.
    pub fn advance_strategy_owner_monitored(
        &mut self,
        completed_stage_id: &str,
        next_active_stage_id: &str,
    ) -> Result<(), CompactCodingPlanError> {
        self.advance_strategy_with_monitoring(completed_stage_id, next_active_stage_id, true)
    }

    fn advance_strategy_with_monitoring(
        &mut self,
        completed_stage_id: &str,
        next_active_stage_id: &str,
        owner_monitored: bool,
    ) -> Result<(), CompactCodingPlanError> {
        validate_step_id(completed_stage_id)?;
        validate_step_id(next_active_stage_id)?;
        if owner_monitored && self.active_strategic_stage_id.as_deref() != Some(completed_stage_id)
        {
            return Err(CompactCodingPlanError::StrategicStageNotActive {
                completed_stage_id: completed_stage_id.to_owned(),
                active_stage_id: self.active_strategic_stage_id.clone(),
            });
        }
        if self.active_strategic_stage_id.as_deref() != Some(completed_stage_id)
            || (!owner_monitored
                && (self.execution_strategic_stage_id.as_deref() != Some(completed_stage_id)
                    || !self.execution_window_settled()))
        {
            return Err(CompactCodingPlanError::StrategicAdvanceNotReady);
        }
        let completed_index = self
            .strategic_stages
            .iter()
            .position(|stage| stage.stable_id == completed_stage_id)
            .ok_or_else(|| CompactCodingPlanError::UnknownStrategicStage {
                stable_id: completed_stage_id.to_owned(),
            })?;
        let next_index = self
            .strategic_stages
            .iter()
            .position(|stage| stage.stable_id == next_active_stage_id)
            .ok_or_else(|| CompactCodingPlanError::UnknownStrategicStage {
                stable_id: next_active_stage_id.to_owned(),
            })?;
        if next_index == completed_index
            || (!owner_monitored
                && self.strategic_stages[next_index].phase != StrategicPlanStagePhase::Pending)
        {
            return Err(CompactCodingPlanError::IllegalTransition);
        }
        let mut next = self.clone();
        next.revision = next_revision(next.revision)?;
        next.strategic_stages[completed_index].phase = StrategicPlanStagePhase::Completed;
        next.strategic_stages[next_index].phase = StrategicPlanStagePhase::InProgress;
        next.active_strategic_stage_id = Some(next_active_stage_id.to_owned());
        next.execution_strategic_stage_id = None;
        next.steps.clear();
        next.active_step_id = None;
        next.next_action = None;
        next.blocker = None;
        next.last_verification = None;
        next.worker_status = CompactPlanWorkerStatus::Running;
        next.reseal()?;
        *self = next;
        Ok(())
    }

    #[must_use]
    pub fn execution_window_settled(&self) -> bool {
        !self.steps.is_empty()
            && self.steps.iter().all(|step| {
                matches!(
                    step.phase,
                    CompactPlanStepPhase::Completed
                        | CompactPlanStepPhase::Implemented
                        | CompactPlanStepPhase::Rejected
                )
            })
    }

    /// A final execution window can propose review, never verified completion.
    /// Inspect phases rather than display statuses, which can also describe
    /// artifacts produced by a step that is still in progress.
    #[must_use]
    pub fn final_stage_ready_for_review(&self, facts: &CompactCodingPlanFacts) -> bool {
        self.final_stage_execution_settled()
            && self
                .steps
                .iter()
                .filter(|step| step.phase != CompactPlanStepPhase::Rejected)
                .all(|step| {
                    step.expected_artifacts
                        .iter()
                        .all(|path| facts.artifacts.contains_key(path))
                })
    }

    fn final_stage_execution_settled(&self) -> bool {
        let Some((last, previous)) = self.strategic_stages.split_last() else {
            return false;
        };
        self.active_strategic_stage_id.as_deref() == Some(last.stable_id.as_str())
            && self.execution_strategic_stage_id == self.active_strategic_stage_id
            && last.phase == StrategicPlanStagePhase::InProgress
            && previous
                .iter()
                .all(|stage| stage.phase == StrategicPlanStagePhase::Completed)
            && self.execution_window_settled()
            && self
                .steps
                .iter()
                .any(|step| step.phase != CompactPlanStepPhase::Rejected)
    }

    /// Reopen the final review step after the authoritative completion
    /// lifecycle returns repair work. Old action/check receipts cannot settle
    /// it again; a new action must supply the evidence.
    pub fn reopen_final_review_step(
        &mut self,
        facts: &CompactCodingPlanFacts,
    ) -> Result<bool, CompactCodingPlanError> {
        self.verify_integrity()?;
        if !self.final_stage_execution_settled() {
            return Ok(false);
        }
        let mut next = self.clone();
        next.revision = next_revision(next.revision)?;
        let step = next
            .steps
            .iter_mut()
            .rev()
            .find(|step| step.phase != CompactPlanStepPhase::Rejected)
            .expect("a settled final window contains a non-rejected step");
        step.phase = CompactPlanStepPhase::InProgress;
        step.action_observed = false;
        step.mutation_observed = false;
        step.passed_checks.clear();
        step.baseline_artifacts = step
            .expected_artifacts
            .iter()
            .map(|path| (path.clone(), facts.artifacts.get(path).copied()))
            .collect();
        next.active_step_id = Some(step.stable_id.clone());
        next.next_action =
            Some("Address the retained completion findings and rerun affected checks".into());
        next.last_action = Some("completion review".into());
        next.last_result = Some("Repair required; independent completion has not passed".into());
        next.blocker = None;
        next.last_verification = None;
        next.worker_status = CompactPlanWorkerStatus::Running;
        next.reseal()?;
        *self = next;
        Ok(true)
    }

    #[must_use]
    pub fn has_pending_strategic_stage(&self) -> bool {
        self.strategic_stages
            .iter()
            .any(|stage| stage.phase == StrategicPlanStagePhase::Pending)
    }

    /// Install or revise one small ordered plan without changing tool authority.
    pub fn set_plan(
        &mut self,
        drafts: Vec<CompactCodingPlanStepDraft>,
        active_step_id: String,
        next_action: String,
        facts: &CompactCodingPlanFacts,
    ) -> Result<(), CompactCodingPlanError> {
        self.set_plan_with_route_requirement(drafts, active_step_id, next_action, facts, true)
    }

    fn set_plan_with_route_requirement(
        &mut self,
        drafts: Vec<CompactCodingPlanStepDraft>,
        active_step_id: String,
        next_action: String,
        facts: &CompactCodingPlanFacts,
        require_tool_route: bool,
    ) -> Result<(), CompactCodingPlanError> {
        validate_drafts(&drafts, require_tool_route)?;
        validate_step_id(&active_step_id)?;
        validate_line(&next_action, MAX_NEXT_ACTION_BYTES, "next action")?;
        if next_action == "none" {
            return Err(CompactCodingPlanError::NextActionRequired);
        }
        if !drafts.iter().any(|step| step.stable_id == active_step_id) {
            return Err(CompactCodingPlanError::UnknownStep {
                stable_id: active_step_id,
            });
        }
        let prior_by_id = self
            .steps
            .iter()
            .map(|step| (step.stable_id.as_str(), step))
            .collect::<BTreeMap<_, _>>();
        let mut steps = Vec::with_capacity(drafts.len());
        for draft in drafts {
            let preserved = prior_by_id.get(draft.stable_id.as_str()).filter(|prior| {
                prior.objective == draft.objective
                    && prior.expected_artifacts == draft.expected_artifacts
            });
            let phase = preserved.map_or(CompactPlanStepPhase::Pending, |step| step.phase);
            let action_observed = preserved.is_some_and(|step| step.action_observed);
            let mutation_observed = preserved.is_some_and(|step| step.mutation_observed);
            let passed_checks = preserved.map_or_else(Vec::new, |step| step.passed_checks.clone());
            let baseline_artifacts = preserved.map_or_else(
                || {
                    draft
                        .expected_artifacts
                        .iter()
                        .map(|path| (path.clone(), facts.artifacts.get(path).copied()))
                        .collect()
                },
                |step| step.baseline_artifacts.clone(),
            );
            steps.push(CompactCodingPlanStep {
                stable_id: draft.stable_id,
                objective: draft.objective,
                expected_artifacts: draft.expected_artifacts,
                tool_route: draft.tool_route,
                phase,
                action_observed,
                mutation_observed,
                baseline_artifacts,
                passed_checks,
            });
        }
        let mut next = self.clone();
        next.revision = next_revision(next.revision)?;
        next.steps = steps;
        next.execution_strategic_stage_id
            .clone_from(&next.active_strategic_stage_id);
        next.active_step_id = Some(active_step_id.clone());
        next.next_action = Some(next_action);
        next.worker_status = CompactPlanWorkerStatus::Running;
        let active = next
            .steps
            .iter_mut()
            .find(|step| step.stable_id == active_step_id)
            .expect("active step was checked");
        next.blocker = if active.phase == CompactPlanStepPhase::Blocked {
            self.blocker.clone()
        } else {
            None
        };
        if active.phase == CompactPlanStepPhase::Pending {
            active.phase = CompactPlanStepPhase::InProgress;
        }
        ensure_active_step_is_viable(&next.steps, &active_step_id)?;
        next.reseal()?;
        next.view(facts)?;
        *self = next;
        Ok(())
    }

    pub fn set_plan_owner_monitored(
        &mut self,
        drafts: Vec<CompactCodingPlanStepDraft>,
        active_step_id: String,
        next_action: String,
        facts: &CompactCodingPlanFacts,
    ) -> Result<(), CompactCodingPlanError> {
        let mut next = self.clone();
        next.steps.clear();
        next.active_step_id = None;
        next.next_action = None;
        next.blocker = None;
        next.last_verification = None;
        next.set_plan_with_route_requirement(drafts, active_step_id, next_action, facts, false)?;
        *self = next;
        Ok(())
    }

    /// Apply one model-requested phase transition and update the next action.
    /// Evidence-sensitive display statuses remain controller-derived.
    pub fn update_step(
        &mut self,
        stable_id: &str,
        requested: CompactPlanStepPhase,
        next_active_step_id: Option<&str>,
        next_action: &str,
        blocker: Option<&str>,
        facts: &CompactCodingPlanFacts,
    ) -> Result<(), CompactCodingPlanError> {
        self.update_step_with_tool_route(
            stable_id,
            requested,
            next_active_step_id,
            next_action,
            blocker,
            None,
            facts,
        )
    }

    /// Apply one phase transition and optionally replace the selected next
    /// active step's exact action-tool route. Tool authority remains external.
    #[allow(clippy::too_many_arguments)]
    pub fn update_step_with_tool_route(
        &mut self,
        stable_id: &str,
        requested: CompactPlanStepPhase,
        next_active_step_id: Option<&str>,
        next_action: &str,
        blocker: Option<&str>,
        active_tool_route: Option<Vec<String>>,
        facts: &CompactCodingPlanFacts,
    ) -> Result<(), CompactCodingPlanError> {
        validate_update_request(
            stable_id,
            requested,
            next_active_step_id,
            next_action,
            blocker,
        )?;
        if let Some(route) = &active_tool_route {
            validate_tool_route(route, true)?;
        }
        let index = self
            .steps
            .iter()
            .position(|step| step.stable_id == stable_id)
            .ok_or_else(|| CompactCodingPlanError::UnknownStep {
                stable_id: stable_id.to_owned(),
            })?;
        let prior = self.steps[index].phase;
        if !legal_transition(prior, requested) {
            return Err(CompactCodingPlanError::IllegalTransition);
        }
        if requested == CompactPlanStepPhase::Implemented {
            let artifact_state = artifact_state(&self.steps[index], facts);
            if !self.steps[index].mutation_observed
                && artifact_state != CompactPlanArtifactState::Present
            {
                return Err(CompactCodingPlanError::ImplementationEvidenceMissing);
            }
        }
        if requested == CompactPlanStepPhase::Completed && !self.steps[index].action_observed {
            return Err(CompactCodingPlanError::CompletionEvidenceMissing);
        }
        let next_active = select_next_active_step(
            &self.steps,
            index,
            stable_id,
            requested,
            next_active_step_id,
        )?;
        let mut next = self.clone();
        next.steps[index].phase = requested;
        next.active_step_id = Some(next_active.clone());
        ensure_active_step_is_viable(&next.steps, &next_active)?;
        let active = next
            .steps
            .iter_mut()
            .find(|step| step.stable_id == next_active)
            .expect("next active step was checked");
        if active.phase == CompactPlanStepPhase::Pending {
            active.phase = CompactPlanStepPhase::InProgress;
        }
        if let Some(route) = active_tool_route {
            active.tool_route = route;
        }
        let unfinished = plan_is_unfinished(&next, facts);
        if unfinished && next_action == "none" {
            return Err(CompactCodingPlanError::NextActionRequired);
        }
        if !unfinished && next_action != "none" {
            return Err(CompactCodingPlanError::TerminalNextActionMustBeNone);
        }
        next.next_action = Some(next_action.to_owned());
        next.blocker = blocker.map(str::to_owned);
        next.worker_status = CompactPlanWorkerStatus::Running;
        if &next == self {
            return Err(CompactCodingPlanError::RedundantUpdate {
                stable_id: stable_id.to_owned(),
                next_action: next_action.to_owned(),
            });
        }
        next.revision = next_revision(next.revision)?;
        next.reseal()?;
        next.view(facts)?;
        *self = next;
        Ok(())
    }

    /// Apply a model-requested phase transition while keeping the redundant
    /// next-action summary controller-owned. The execution plan already
    /// contains the next step objective, so asking the model to restate it is
    /// both wasteful and ambiguous at a one-step stage boundary.
    pub fn update_step_with_controller_action(
        &mut self,
        stable_id: &str,
        requested: CompactPlanStepPhase,
        next_active_step_id: Option<&str>,
        blocker: Option<&str>,
        active_tool_route: Option<Vec<String>>,
        facts: &CompactCodingPlanFacts,
    ) -> Result<(), CompactCodingPlanError> {
        let index = self
            .steps
            .iter()
            .position(|step| step.stable_id == stable_id)
            .ok_or_else(|| CompactCodingPlanError::UnknownStep {
                stable_id: stable_id.to_owned(),
            })?;
        let next_active = select_next_active_step(
            &self.steps,
            index,
            stable_id,
            requested,
            next_active_step_id,
        )?;
        let mut preview = self.clone();
        preview.steps[index].phase = requested;
        preview.active_step_id = Some(next_active.clone());
        let next_action = if plan_is_unfinished(&preview, facts) {
            let objective = preview
                .steps
                .iter()
                .find(|step| step.stable_id == next_active)
                .map(|step| step.objective.as_str())
                .ok_or_else(|| CompactCodingPlanError::UnknownStep {
                    stable_id: next_active.clone(),
                })?;
            bounded_controller_next_action(objective, &next_active)
        } else {
            "none".to_owned()
        };
        self.update_step_with_tool_route(
            stable_id,
            requested,
            next_active_step_id,
            &next_action,
            blocker,
            active_tool_route,
            facts,
        )
    }

    /// Keep the plan as the model's progress journal under owner monitoring.
    /// Phase changes do not certify implementation, tests or verification.
    pub fn update_step_owner_monitored(
        &mut self,
        stable_id: &str,
        requested: CompactPlanStepPhase,
        next_active_step_id: Option<&str>,
        blocker: Option<&str>,
        active_tool_route: Option<Vec<String>>,
        facts: &CompactCodingPlanFacts,
    ) -> Result<(), CompactCodingPlanError> {
        let index = self
            .steps
            .iter()
            .position(|step| step.stable_id == stable_id)
            .ok_or_else(|| CompactCodingPlanError::UnknownStep {
                stable_id: stable_id.to_owned(),
            })?;
        let next_active = next_active_step_id.unwrap_or(stable_id);
        if !self.steps.iter().any(|step| step.stable_id == next_active) {
            return Err(CompactCodingPlanError::UnknownStep {
                stable_id: next_active.to_owned(),
            });
        }
        if let Some(route) = &active_tool_route {
            validate_tool_route(route, true)?;
        }
        let mut next = self.clone();
        next.steps[index].phase = requested;
        next.active_step_id = Some(next_active.to_owned());
        let active = next
            .steps
            .iter_mut()
            .find(|step| step.stable_id == next_active)
            .expect("active step existence was checked");
        if active.phase == CompactPlanStepPhase::Pending {
            active.phase = CompactPlanStepPhase::InProgress;
        }
        if let Some(route) = active_tool_route {
            active.tool_route = route;
        }
        next.next_action = Some(
            if active.phase == CompactPlanStepPhase::Completed
                && next
                    .steps
                    .iter()
                    .all(|step| step.phase == CompactPlanStepPhase::Completed)
            {
                "none".to_owned()
            } else {
                let active = next
                    .steps
                    .iter()
                    .find(|step| step.stable_id == next_active)
                    .expect("active step existence was checked");
                bounded_controller_next_action(&active.objective, next_active)
            },
        );
        validate_update_request(
            stable_id,
            requested,
            next_active_step_id,
            next.next_action.as_deref().expect("next action is present"),
            blocker,
        )?;
        next.blocker = blocker.map(str::to_owned);
        next.worker_status = CompactPlanWorkerStatus::Running;
        if &next == self {
            return Ok(());
        }
        next.revision = next_revision(next.revision)?;
        next.reseal()?;
        next.view(facts)?;
        *self = next;
        Ok(())
    }

    /// Record one settled action in bounded, normalized form.
    pub fn record_action(
        &mut self,
        action: &str,
        result: &str,
        effect: CompactPlanActionEffect,
    ) -> Result<(), CompactCodingPlanError> {
        self.record_action_with_check(action, result, effect, None, false)
    }

    /// Record one settled action plus an optional controller-derived check
    /// identity. A failed repeat removes the prior pass for that exact check.
    /// A non-check source mutation can explicitly invalidate the active
    /// step's receipts; process checks may create their own output artifacts
    /// without erasing earlier checks in the same required sequence.
    pub fn record_action_with_check(
        &mut self,
        action: &str,
        result: &str,
        effect: CompactPlanActionEffect,
        check: Option<CompactPlanCheckObservation>,
        invalidate_prior_checks: bool,
    ) -> Result<(), CompactCodingPlanError> {
        validate_line(action, MAX_ACTION_BYTES, "last action")?;
        validate_line(result, MAX_RESULT_BYTES, "result")?;
        if let Some(check) = &check {
            validate_check_observation(check)?;
        }
        let mut next = self.clone();
        next.revision = next_revision(next.revision)?;
        next.last_action = Some(action.to_owned());
        next.last_result = Some(result.to_owned());
        next.worker_status = CompactPlanWorkerStatus::Running;
        if let Some(active_id) = &next.active_step_id
            && let Some(active) = next
                .steps
                .iter_mut()
                .find(|step| step.stable_id == *active_id)
        {
            active.action_observed = true;
            if effect == CompactPlanActionEffect::Mutation {
                active.mutation_observed = true;
            }
            if invalidate_prior_checks {
                active.passed_checks.clear();
            }
            if let Some(check) = check {
                active
                    .passed_checks
                    .retain(|retained| retained.identity_sha256 != check.identity_sha256);
                if check.passed {
                    active.passed_checks.push(CompactPlanPassedCheck {
                        identity_sha256: check.identity_sha256,
                        label: check.label,
                        result: result.to_owned(),
                    });
                    if active.passed_checks.len() > MAX_COMPACT_PLAN_PASSED_CHECKS {
                        let excess = active.passed_checks.len() - MAX_COMPACT_PLAN_PASSED_CHECKS;
                        active.passed_checks.drain(..excess);
                    }
                }
            }
        }
        next.reseal()?;
        *self = next;
        Ok(())
    }

    /// Bind the most recent independent verifier outcome to its workspace.
    pub fn record_verification(
        &mut self,
        workspace_revision: Sha256Digest,
        passed: bool,
    ) -> Result<(), CompactCodingPlanError> {
        let mut next = self.clone();
        next.revision = next_revision(next.revision)?;
        next.last_verification = Some(CompactPlanVerification {
            workspace_revision,
            passed,
        });
        next.reseal()?;
        *self = next;
        Ok(())
    }

    /// Mark an unfinished worker as interrupted without erasing its work state.
    pub fn mark_interrupted(&mut self) -> Result<(), CompactCodingPlanError> {
        let mut next = self.clone();
        next.revision = next_revision(next.revision)?;
        next.worker_status = CompactPlanWorkerStatus::Interrupted;
        next.last_result = Some("interrupted".to_owned());
        next.reseal()?;
        *self = next;
        Ok(())
    }

    /// Mark a restored worker running while preserving all retained plan facts.
    pub fn mark_running(&mut self) -> Result<(), CompactCodingPlanError> {
        let mut next = self.clone();
        next.revision = next_revision(next.revision)?;
        next.worker_status = CompactPlanWorkerStatus::Running;
        next.reseal()?;
        *self = next;
        Ok(())
    }

    /// Produce the bounded model-facing projection without controller hashes.
    pub fn view(
        &self,
        facts: &CompactCodingPlanFacts,
    ) -> Result<CompactCodingPlanView, CompactCodingPlanError> {
        self.verify_integrity()?;
        let verification_status = self.verification_status(facts.workspace_revision);
        let mut steps = Vec::with_capacity(self.steps.len());
        for step in &self.steps {
            let artifact_state = artifact_state(step, facts);
            let base = base_status(step, artifact_state, verification_status);
            let interrupted = self.worker_status == CompactPlanWorkerStatus::Interrupted
                && self.active_step_id.as_deref() == Some(step.stable_id.as_str())
                && !matches!(
                    base,
                    CodingStepDisplayStatus::Completed
                        | CodingStepDisplayStatus::Verified
                        | CodingStepDisplayStatus::Rejected
                );
            steps.push(CompactCodingPlanStepView {
                stable_id: step.stable_id.clone(),
                objective: step.objective.clone(),
                status: if interrupted {
                    CodingStepDisplayStatus::Interrupted
                } else {
                    base
                },
                resume_status: interrupted.then_some(base),
                artifact_state,
                verification_status,
                expected_artifacts: step.expected_artifacts.clone(),
                tool_route: step.tool_route.clone(),
            });
        }
        let view = CompactCodingPlanView {
            schema: "local-ai.hierarchical-coding-plan-view.v2".to_owned(),
            revision: self.revision,
            worker_status: self.worker_status,
            active_step_id: self.active_step_id.clone(),
            strategy: self
                .active_strategic_stage_id
                .as_ref()
                .map(|active_stage_id| StrategicPlanView {
                    active_stage_id: active_stage_id.clone(),
                    stages: self.strategic_stages.clone(),
                }),
            execution_stage_id: self.execution_strategic_stage_id.clone(),
            steps,
        };
        let bytes = serde_json::to_vec(&view)?;
        if bytes.len() > MAX_COMPACT_PLAN_VIEW_BYTES {
            return Err(CompactCodingPlanError::PlanViewOversized {
                actual: bytes.len(),
            });
        }
        Ok(view)
    }

    /// Return the fixed, bounded resume note separately from the plan view.
    pub fn handoff_note(
        &self,
        facts: &CompactCodingPlanFacts,
    ) -> Result<Option<CodingHandoffNote>, CompactCodingPlanError> {
        let view = self.view(facts)?;
        self.handoff_note_from_view(&view)
    }

    fn verification_status(
        &self,
        workspace_revision: Sha256Digest,
    ) -> CompactPlanVerificationStatus {
        match &self.last_verification {
            None => CompactPlanVerificationStatus::NotRun,
            Some(last) if last.workspace_revision != workspace_revision => {
                CompactPlanVerificationStatus::Stale
            }
            Some(last) if last.passed => CompactPlanVerificationStatus::Passed,
            Some(_) => CompactPlanVerificationStatus::Failed,
        }
    }

    fn handoff_note_from_view(
        &self,
        view: &CompactCodingPlanView,
    ) -> Result<Option<CodingHandoffNote>, CompactCodingPlanError> {
        let Some(active_id) = self.active_step_id.as_deref().or_else(|| {
            self.steps
                .iter()
                .rev()
                .find(|step| step.phase != CompactPlanStepPhase::Rejected)
                .map(|step| step.stable_id.as_str())
        }) else {
            return Ok(None);
        };
        let status = view
            .steps
            .iter()
            .find(|step| step.stable_id == active_id)
            .map(|step| step.status)
            .ok_or_else(|| CompactCodingPlanError::UnknownStep {
                stable_id: active_id.to_owned(),
            })?;
        let terminal = view.steps.iter().all(|step| {
            matches!(
                step.status,
                CodingStepDisplayStatus::Completed
                    | CodingStepDisplayStatus::Verified
                    | CodingStepDisplayStatus::Rejected
            )
        });
        if !terminal && self.next_action.as_deref() == Some("none") {
            return Err(CompactCodingPlanError::NextActionRequired);
        }
        let note = CodingHandoffNote {
            step_id: active_id.to_owned(),
            status,
            last_action: self
                .last_action
                .clone()
                .unwrap_or_else(|| "none".to_owned()),
            result: self
                .last_result
                .clone()
                .unwrap_or_else(|| "none".to_owned()),
            next_action: if terminal {
                "none".to_owned()
            } else {
                self.next_action
                    .clone()
                    .ok_or(CompactCodingPlanError::NextActionRequired)?
            },
            blocker: self.blocker.clone(),
        };
        note.validate()?;
        Ok(Some(note))
    }

    fn validate_state(&self) -> Result<(), CompactCodingPlanError> {
        validate_strategic_state(
            &self.strategic_stages,
            self.active_strategic_stage_id.as_deref(),
        )?;
        if let Some(execution_stage_id) = self.execution_strategic_stage_id.as_deref()
            && (self.strategic_stages.is_empty()
                || !self
                    .strategic_stages
                    .iter()
                    .any(|stage| stage.stable_id == execution_stage_id))
        {
            return Err(CompactCodingPlanError::UnknownStrategicStage {
                stable_id: execution_stage_id.to_owned(),
            });
        }
        if self.steps.is_empty() {
            if self.active_step_id.is_some()
                || self.next_action.is_some()
                || self.blocker.is_some()
                || self.execution_strategic_stage_id.is_some()
            {
                return Err(CompactCodingPlanError::EmptyPlanHasState);
            }
            if let Some(value) = &self.last_action {
                validate_line(value, MAX_ACTION_BYTES, "last action")?;
            }
            if let Some(value) = &self.last_result {
                validate_line(value, MAX_RESULT_BYTES, "result")?;
            }
            return Ok(());
        }
        let drafts = self
            .steps
            .iter()
            .map(|step| CompactCodingPlanStepDraft {
                stable_id: step.stable_id.clone(),
                objective: step.objective.clone(),
                expected_artifacts: step.expected_artifacts.clone(),
                tool_route: step.tool_route.clone(),
            })
            .collect::<Vec<_>>();
        // Retain historical plans and optional owner-monitored recommendations.
        // Strict plan creation and explicit route updates still require a route.
        validate_drafts(&drafts, false)?;
        let active = self
            .active_step_id
            .as_deref()
            .ok_or(CompactCodingPlanError::ActiveStepRequired)?;
        if !self.steps.iter().any(|step| step.stable_id == active) {
            return Err(CompactCodingPlanError::UnknownStep {
                stable_id: active.to_owned(),
            });
        }
        let active_phase = self
            .steps
            .iter()
            .find(|step| step.stable_id == active)
            .map(|step| step.phase)
            .expect("active step existence was checked");
        if active_phase == CompactPlanStepPhase::Blocked && self.blocker.is_none() {
            return Err(CompactCodingPlanError::BlockerRequired);
        }
        if active_phase != CompactPlanStepPhase::Blocked && self.blocker.is_some() {
            return Err(CompactCodingPlanError::UnexpectedBlocker);
        }
        for step in &self.steps {
            let keys = step
                .baseline_artifacts
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>();
            let expected = step
                .expected_artifacts
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>();
            if keys != expected {
                return Err(CompactCodingPlanError::BaselineArtifactMismatch);
            }
            validate_passed_checks(&step.passed_checks)?;
        }
        let next_action = self
            .next_action
            .as_deref()
            .ok_or(CompactCodingPlanError::NextActionRequired)?;
        validate_line(next_action, MAX_NEXT_ACTION_BYTES, "next action")?;
        if let Some(value) = &self.blocker {
            validate_line(value, MAX_BLOCKER_BYTES, "blocker")?;
        }
        if let Some(value) = &self.last_action {
            validate_line(value, MAX_ACTION_BYTES, "last action")?;
        }
        if let Some(value) = &self.last_result {
            validate_line(value, MAX_RESULT_BYTES, "result")?;
        }
        Ok(())
    }

    fn compute_integrity(&self) -> Result<Sha256Digest, CompactCodingPlanError> {
        let mut preimage = self.clone();
        preimage.integrity_sha256 = zero_digest();
        Ok(Sha256Digest::hash(&serde_json::to_vec(&preimage)?))
    }

    fn reseal(&mut self) -> Result<(), CompactCodingPlanError> {
        self.integrity_sha256 = zero_digest();
        self.validate_state()?;
        self.integrity_sha256 = self.compute_integrity()?;
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum CompactCodingPlanError {
    #[error("compact coding plan JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported compact coding plan schema {actual}")]
    UnsupportedSchema { actual: u16 },
    #[error("compact coding plan integrity mismatch")]
    IntegrityMismatch,
    #[error(
        "compact coding plan must contain between {MIN_COMPACT_PLAN_STEPS} and {MAX_COMPACT_PLAN_STEPS} steps"
    )]
    InvalidStepCount,
    #[error("strategic plan must contain between 2 and {MAX_STRATEGIC_PLAN_STAGES} stages")]
    InvalidStrategicStageCount,
    #[error("the strategic plan is initial-only")]
    StrategyAlreadySet,
    #[error("the strategic stage cannot advance until its execution window is settled")]
    StrategicAdvanceNotReady,
    #[error(
        "completed_stage_id '{completed_stage_id}' is not active; current active_stage_id is {active_stage_id:?}"
    )]
    StrategicStageNotActive {
        completed_stage_id: String,
        active_stage_id: Option<String>,
    },
    #[error("unknown strategic plan stage: {stable_id}")]
    UnknownStrategicStage { stable_id: String },
    #[error(
        "invalid compact coding plan step ID; expected 1-{MAX_COMPACT_PLAN_STEP_ID_BYTES} ASCII characters matching {COMPACT_PLAN_STEP_ID_PATTERN} (use underscores, never hyphens)"
    )]
    InvalidStepId,
    #[error("duplicate compact coding plan step ID: {stable_id}")]
    DuplicateStepId { stable_id: String },
    #[error("unknown compact coding plan step: {stable_id}")]
    UnknownStep { stable_id: String },
    #[error(
        "invalid bounded compact coding plan text: {field}; require nonempty single-line text with no leading or trailing whitespace and at most {maximum_bytes} UTF-8 bytes (received {actual_bytes})"
    )]
    InvalidText {
        field: &'static str,
        actual_bytes: usize,
        maximum_bytes: usize,
    },
    #[error(
        "invalid expected artifact path {path:?}: {reason}; use a concrete repository-relative file path, not a directory"
    )]
    InvalidArtifactPath { path: String, reason: &'static str },
    #[error("too many expected artifacts for step {stable_id}: {actual} exceeds maximum {maximum}")]
    TooManyExpectedArtifacts {
        stable_id: String,
        actual: usize,
        maximum: usize,
    },
    #[error("duplicate expected artifact path: {path}")]
    DuplicateArtifactPath { path: String },
    #[error("a new compact plan step requires one or two exact action-tool names")]
    ToolRouteRequired,
    #[error("invalid compact plan tool route: {reason}")]
    InvalidToolRoute { reason: &'static str },
    #[error("active step is required for a nonempty plan")]
    ActiveStepRequired,
    #[error("an unfinished compact coding plan cannot activate a terminal step")]
    ActiveStepTerminal,
    #[error("empty compact coding plan unexpectedly carries active state")]
    EmptyPlanHasState,
    #[error("compact coding plan step transition is not legal")]
    IllegalTransition,
    #[error(
        "plan step {stable_id} already has this status, active step, next action, and blocker; do not call plan.update again; execute the retained next action now through one of the active step's plan-bound tools: {next_action}"
    )]
    RedundantUpdate {
        stable_id: String,
        next_action: String,
    },
    #[error("implemented status requires a settled mutation or current expected artifacts")]
    ImplementationEvidenceMissing,
    #[error("completed status requires a settled action on the active execution step")]
    CompletionEvidenceMissing,
    #[error("unfinished compact coding work requires one concrete next action")]
    NextActionRequired,
    #[error("terminal compact coding work must use next_action=none")]
    TerminalNextActionMustBeNone,
    #[error("blocked compact coding work requires a blocker")]
    BlockerRequired,
    #[error("a blocked compact coding plan step must remain the active step")]
    BlockedStepMustRemainActive,
    #[error("a blocker is only valid for blocked compact coding work")]
    UnexpectedBlocker,
    #[error("compact coding plan baseline artifacts do not match expected artifacts")]
    BaselineArtifactMismatch,
    #[error("compact coding plan check receipts are invalid or exceed their bound")]
    InvalidCheckReceipts,
    #[error("compact coding plan revision overflow")]
    RevisionOverflow,
    #[error("compact coding plan model view is {actual} bytes, above the hard bound")]
    PlanViewOversized { actual: usize },
    #[error("compact coding handoff note is {actual} bytes, above the hard bound")]
    HandoffNoteOversized { actual: usize },
}

fn validate_strategic_drafts(
    drafts: &[StrategicPlanStageDraft],
) -> Result<(), CompactCodingPlanError> {
    if !(2..=MAX_STRATEGIC_PLAN_STAGES).contains(&drafts.len()) {
        return Err(CompactCodingPlanError::InvalidStrategicStageCount);
    }
    let mut ids = BTreeSet::new();
    for stage in drafts {
        validate_step_id(&stage.stable_id)?;
        if !ids.insert(stage.stable_id.clone()) {
            return Err(CompactCodingPlanError::DuplicateStepId {
                stable_id: stage.stable_id.clone(),
            });
        }
        validate_line(&stage.objective, MAX_OBJECTIVE_BYTES, "strategic objective")?;
        validate_line(
            &stage.acceptance_criterion,
            MAX_OBJECTIVE_BYTES,
            "strategic acceptance criterion",
        )?;
    }
    Ok(())
}

fn validate_strategic_state(
    stages: &[StrategicPlanStage],
    active_stage_id: Option<&str>,
) -> Result<(), CompactCodingPlanError> {
    if stages.is_empty() {
        return if active_stage_id.is_none() {
            Ok(())
        } else {
            Err(CompactCodingPlanError::EmptyPlanHasState)
        };
    }
    let drafts = stages
        .iter()
        .map(|stage| StrategicPlanStageDraft {
            stable_id: stage.stable_id.clone(),
            objective: stage.objective.clone(),
            acceptance_criterion: stage.acceptance_criterion.clone(),
        })
        .collect::<Vec<_>>();
    validate_strategic_drafts(&drafts)?;
    let active = active_stage_id.ok_or(CompactCodingPlanError::ActiveStepRequired)?;
    let Some(stage) = stages.iter().find(|stage| stage.stable_id == active) else {
        return Err(CompactCodingPlanError::UnknownStrategicStage {
            stable_id: active.to_owned(),
        });
    };
    if !matches!(
        stage.phase,
        StrategicPlanStagePhase::InProgress | StrategicPlanStagePhase::Blocked
    ) {
        return Err(CompactCodingPlanError::ActiveStepTerminal);
    }
    if stages
        .iter()
        .filter(|stage| stage.phase == StrategicPlanStagePhase::InProgress)
        .count()
        > 1
    {
        return Err(CompactCodingPlanError::IllegalTransition);
    }
    Ok(())
}

fn validate_drafts(
    drafts: &[CompactCodingPlanStepDraft],
    require_tool_route: bool,
) -> Result<(), CompactCodingPlanError> {
    if !(MIN_COMPACT_PLAN_STEPS..=MAX_COMPACT_PLAN_STEPS).contains(&drafts.len()) {
        return Err(CompactCodingPlanError::InvalidStepCount);
    }
    let mut ids = BTreeSet::new();
    for step in drafts {
        validate_step_id(&step.stable_id)?;
        if !ids.insert(step.stable_id.clone()) {
            return Err(CompactCodingPlanError::DuplicateStepId {
                stable_id: step.stable_id.clone(),
            });
        }
        validate_line(&step.objective, MAX_OBJECTIVE_BYTES, "objective")?;
        validate_tool_route(&step.tool_route, require_tool_route)?;
        if step.expected_artifacts.len() > MAX_EXPECTED_ARTIFACTS {
            return Err(CompactCodingPlanError::TooManyExpectedArtifacts {
                stable_id: step.stable_id.clone(),
                actual: step.expected_artifacts.len(),
                maximum: MAX_EXPECTED_ARTIFACTS,
            });
        }
        let mut artifacts = BTreeSet::new();
        for path in &step.expected_artifacts {
            validate_artifact_path(path)?;
            if !artifacts.insert(path.clone()) {
                return Err(CompactCodingPlanError::DuplicateArtifactPath { path: path.clone() });
            }
        }
    }
    Ok(())
}

fn validate_tool_route(route: &[String], required: bool) -> Result<(), CompactCodingPlanError> {
    if route.is_empty() {
        return if required {
            Err(CompactCodingPlanError::ToolRouteRequired)
        } else {
            Ok(())
        };
    }
    if route.len() > MAX_COMPACT_PLAN_TOOL_ROUTE {
        return Err(CompactCodingPlanError::InvalidToolRoute {
            reason: "at most two action tools are allowed",
        });
    }
    let mut names = BTreeSet::new();
    for name in route {
        if name.trim() != name
            || name.is_empty()
            || name.len() > MAX_COMPACT_PLAN_TOOL_NAME_BYTES
            || name.chars().any(char::is_control)
            || !names.insert(name)
        {
            return Err(CompactCodingPlanError::InvalidToolRoute {
                reason: "names must be unique, bounded, nonempty single-line strings",
            });
        }
    }
    Ok(())
}

fn validate_update_request(
    stable_id: &str,
    requested: CompactPlanStepPhase,
    next_active_step_id: Option<&str>,
    next_action: &str,
    blocker: Option<&str>,
) -> Result<(), CompactCodingPlanError> {
    validate_step_id(stable_id)?;
    validate_line(next_action, MAX_NEXT_ACTION_BYTES, "next action")?;
    if let Some(value) = blocker {
        validate_line(value, MAX_BLOCKER_BYTES, "blocker")?;
    }
    if requested == CompactPlanStepPhase::Pending {
        return Err(CompactCodingPlanError::IllegalTransition);
    }
    if requested == CompactPlanStepPhase::Blocked && blocker.is_none() {
        return Err(CompactCodingPlanError::BlockerRequired);
    }
    if requested == CompactPlanStepPhase::Blocked && next_active_step_id.is_some() {
        return Err(CompactCodingPlanError::BlockedStepMustRemainActive);
    }
    if requested != CompactPlanStepPhase::Blocked && blocker.is_some() {
        return Err(CompactCodingPlanError::UnexpectedBlocker);
    }
    Ok(())
}

fn bounded_controller_next_action(objective: &str, step_id: &str) -> String {
    if objective.len() <= MAX_NEXT_ACTION_BYTES {
        objective.to_owned()
    } else {
        format!("Continue execution step {step_id}")
    }
}

fn select_next_active_step(
    steps: &[CompactCodingPlanStep],
    current_index: usize,
    current_id: &str,
    requested: CompactPlanStepPhase,
    selected: Option<&str>,
) -> Result<String, CompactCodingPlanError> {
    if let Some(candidate) = selected {
        validate_step_id(candidate)?;
        if !steps.iter().any(|step| step.stable_id == candidate) {
            return Err(CompactCodingPlanError::UnknownStep {
                stable_id: candidate.to_owned(),
            });
        }
        return Ok(candidate.to_owned());
    }
    if matches!(
        requested,
        CompactPlanStepPhase::InProgress | CompactPlanStepPhase::Blocked
    ) {
        return Ok(current_id.to_owned());
    }
    Ok(steps
        .iter()
        .skip(current_index + 1)
        .chain(steps.iter().take(current_index + 1))
        .find(|step| {
            !matches!(
                step.phase,
                CompactPlanStepPhase::Completed
                    | CompactPlanStepPhase::Implemented
                    | CompactPlanStepPhase::Rejected
            ) && step.stable_id != current_id
        })
        .map_or_else(|| current_id.to_owned(), |step| step.stable_id.clone()))
}

fn ensure_active_step_is_viable(
    steps: &[CompactCodingPlanStep],
    active_id: &str,
) -> Result<(), CompactCodingPlanError> {
    let active_terminal = steps
        .iter()
        .find(|step| step.stable_id == active_id)
        .is_some_and(|step| {
            matches!(
                step.phase,
                CompactPlanStepPhase::Completed
                    | CompactPlanStepPhase::Implemented
                    | CompactPlanStepPhase::Rejected
            )
        });
    let unfinished = steps.iter().any(|step| {
        !matches!(
            step.phase,
            CompactPlanStepPhase::Completed
                | CompactPlanStepPhase::Implemented
                | CompactPlanStepPhase::Rejected
        )
    });
    if active_terminal && unfinished {
        return Err(CompactCodingPlanError::ActiveStepTerminal);
    }
    Ok(())
}

fn plan_is_unfinished(plan: &CompactCodingPlan, facts: &CompactCodingPlanFacts) -> bool {
    let verification = plan.verification_status(facts.workspace_revision);
    plan.steps.iter().any(|step| {
        !matches!(
            step.phase,
            CompactPlanStepPhase::Completed | CompactPlanStepPhase::Rejected
        ) && !matches!(
            base_status(step, artifact_state(step, facts), verification),
            CodingStepDisplayStatus::Verified
        )
    })
}

fn validate_step_id(value: &str) -> Result<(), CompactCodingPlanError> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_COMPACT_PLAN_STEP_ID_BYTES
        || !bytes[0].is_ascii_lowercase()
        || bytes
            .iter()
            .any(|byte| !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_'))
    {
        return Err(CompactCodingPlanError::InvalidStepId);
    }
    Ok(())
}

fn validate_line(
    value: &str,
    maximum_bytes: usize,
    field: &'static str,
) -> Result<(), CompactCodingPlanError> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > maximum_bytes
        || value.chars().any(char::is_control)
    {
        return Err(CompactCodingPlanError::InvalidText {
            field,
            actual_bytes: value.len(),
            maximum_bytes,
        });
    }
    Ok(())
}

fn validate_check_observation(
    check: &CompactPlanCheckObservation,
) -> Result<(), CompactCodingPlanError> {
    if check.identity_sha256 == zero_digest()
        || validate_line(
            &check.label,
            MAX_COMPACT_PLAN_CHECK_LABEL_BYTES,
            "check label",
        )
        .is_err()
    {
        return Err(CompactCodingPlanError::InvalidCheckReceipts);
    }
    Ok(())
}

fn validate_passed_checks(checks: &[CompactPlanPassedCheck]) -> Result<(), CompactCodingPlanError> {
    if checks.len() > MAX_COMPACT_PLAN_PASSED_CHECKS {
        return Err(CompactCodingPlanError::InvalidCheckReceipts);
    }
    let mut identities = BTreeSet::new();
    for check in checks {
        if check.identity_sha256 == zero_digest()
            || !identities.insert(check.identity_sha256)
            || validate_line(
                &check.label,
                MAX_COMPACT_PLAN_CHECK_LABEL_BYTES,
                "check label",
            )
            .is_err()
            || validate_line(&check.result, MAX_RESULT_BYTES, "check result").is_err()
        {
            return Err(CompactCodingPlanError::InvalidCheckReceipts);
        }
    }
    Ok(())
}

fn validate_artifact_path(value: &str) -> Result<(), CompactCodingPlanError> {
    let reason = if value.is_empty() {
        Some("the path is empty")
    } else if value.len() > MAX_ARTIFACT_PATH_BYTES {
        Some("the path exceeds 256 bytes")
    } else if value.starts_with('/') {
        Some("absolute paths are forbidden")
    } else if value.ends_with('/') {
        Some("a trailing slash names a directory")
    } else if value.contains('\\') {
        Some("backslashes are forbidden")
    } else if value.split('/').any(str::is_empty) {
        Some("empty path components are forbidden")
    } else if value
        .split('/')
        .any(|component| matches!(component, "." | ".."))
    {
        Some("dot and parent-directory components are forbidden")
    } else if value.chars().any(char::is_control) {
        Some("control characters are forbidden")
    } else {
        None
    };
    if let Some(reason) = reason {
        return Err(CompactCodingPlanError::InvalidArtifactPath {
            path: value.to_owned(),
            reason,
        });
    }
    Ok(())
}

const fn legal_transition(prior: CompactPlanStepPhase, next: CompactPlanStepPhase) -> bool {
    match prior {
        CompactPlanStepPhase::Pending => matches!(
            next,
            CompactPlanStepPhase::InProgress
                | CompactPlanStepPhase::Blocked
                | CompactPlanStepPhase::Rejected
        ),
        CompactPlanStepPhase::InProgress => matches!(
            next,
            CompactPlanStepPhase::InProgress
                | CompactPlanStepPhase::Completed
                | CompactPlanStepPhase::Implemented
                | CompactPlanStepPhase::Blocked
                | CompactPlanStepPhase::Rejected
        ),
        CompactPlanStepPhase::Blocked => matches!(
            next,
            CompactPlanStepPhase::InProgress | CompactPlanStepPhase::Rejected
        ),
        CompactPlanStepPhase::Completed
        | CompactPlanStepPhase::Implemented
        | CompactPlanStepPhase::Rejected => false,
    }
}

fn artifact_state(
    step: &CompactCodingPlanStep,
    facts: &CompactCodingPlanFacts,
) -> CompactPlanArtifactState {
    if step.expected_artifacts.is_empty() {
        return if step.mutation_observed {
            CompactPlanArtifactState::Partial
        } else {
            CompactPlanArtifactState::Absent
        };
    }
    let changed = step
        .expected_artifacts
        .iter()
        .filter(|path| {
            let current = facts.artifacts.get(*path).copied();
            let baseline = step.baseline_artifacts.get(*path).copied().flatten();
            current.is_some() && current != baseline
        })
        .count();
    if changed == step.expected_artifacts.len() {
        CompactPlanArtifactState::Present
    } else if changed > 0 || step.mutation_observed {
        CompactPlanArtifactState::Partial
    } else {
        CompactPlanArtifactState::Absent
    }
}

const fn base_status(
    step: &CompactCodingPlanStep,
    artifact_state: CompactPlanArtifactState,
    verification: CompactPlanVerificationStatus,
) -> CodingStepDisplayStatus {
    match step.phase {
        CompactPlanStepPhase::Rejected => CodingStepDisplayStatus::Rejected,
        CompactPlanStepPhase::Blocked => CodingStepDisplayStatus::Blocked,
        CompactPlanStepPhase::Completed => CodingStepDisplayStatus::Completed,
        _ if matches!(verification, CompactPlanVerificationStatus::Passed)
            && matches!(step.phase, CompactPlanStepPhase::Implemented)
            && (matches!(artifact_state, CompactPlanArtifactState::Present)
                || (step.expected_artifacts.is_empty() && step.mutation_observed)) =>
        {
            CodingStepDisplayStatus::Verified
        }
        CompactPlanStepPhase::Implemented => CodingStepDisplayStatus::ImplementedUnverified,
        _ if matches!(artifact_state, CompactPlanArtifactState::Partial) => {
            CodingStepDisplayStatus::PartiallyImplemented
        }
        _ if matches!(artifact_state, CompactPlanArtifactState::Present) => {
            CodingStepDisplayStatus::ImplementedUnverified
        }
        CompactPlanStepPhase::InProgress => CodingStepDisplayStatus::InProgress,
        CompactPlanStepPhase::Pending => CodingStepDisplayStatus::Pending,
    }
}

fn next_revision(current: u64) -> Result<u64, CompactCodingPlanError> {
    current
        .checked_add(1)
        .ok_or(CompactCodingPlanError::RevisionOverflow)
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}
