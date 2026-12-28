//! Durable advisory coding-plan state for one cumulative workbench.

use crate::cumulative_catalog::CumulativeCapabilityArea;
use local_ai_controller::{
    COMPACT_PLAN_STEP_ID_PATTERN, CompactCodingPlan, CompactCodingPlanError,
    CompactCodingPlanStepDraft, CompactPlanStepPhase, MAX_COMPACT_PLAN_ARTIFACT_PATH_BYTES,
    MAX_COMPACT_PLAN_BLOCKER_BYTES, MAX_COMPACT_PLAN_EXPECTED_ARTIFACTS,
    MAX_COMPACT_PLAN_OBJECTIVE_BYTES, MAX_COMPACT_PLAN_STEP_ID_BYTES, MAX_COMPACT_PLAN_STEPS,
    MAX_COMPACT_PLAN_TOOL_ROUTE, MAX_STRATEGIC_PLAN_STAGES, MIN_COMPACT_PLAN_STEPS,
    StrategicPlanStageDraft,
};
use local_ai_core::{
    EventId, MessageId, ModelTurnId, Sha256Digest, ToolDefinition,
    WorkbenchId,
};
#[cfg(test)]
use local_ai_core::{PlanId, PlanNodeId, TaskId};
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::Read as _;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use tempfile::NamedTempFile;
use thiserror::Error;

const STORE_VERSION: u16 = 1;
const MAX_RECORD_BYTES: u64 = 128 * 1024;
const MAX_HISTORY_RECORDS: usize = 100_000;

pub const PLAN_SET_TOOL: &str = "plan.set";
pub const PLAN_UPDATE_TOOL: &str = "plan.update";
pub use crate::session_scope::{CumulativeTacticalPlanScope, PLAN_READ_TOOL};
pub const STRATEGY_SET_TOOL: &str = "strategy.set";
pub const STRATEGY_ADVANCE_TOOL: &str = "strategy.advance";

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeStrategicPlanSetRequest {
    #[schemars(length(min = 2, max = MAX_STRATEGIC_PLAN_STAGES))]
    pub stages: Vec<StrategicPlanStageDraft>,
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_STEP_ID_BYTES),
        regex(pattern = COMPACT_PLAN_STEP_ID_PATTERN),
        description = "The stable_id of the first active strategic stage."
    )]
    pub active_stage_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeStrategicPlanAdvanceRequest {
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_STEP_ID_BYTES),
        regex(pattern = COMPACT_PLAN_STEP_ID_PATTERN)
    )]
    pub completed_stage_id: String,
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_STEP_ID_BYTES),
        regex(pattern = COMPACT_PLAN_STEP_ID_PATTERN)
    )]
    pub next_active_stage_id: String,
}

/// Model-facing execution step. The runtime strings deliberately preserve
/// exact older pending calls, while the generated schema exposes only the
/// stable capability vocabulary. Exact action selection remains controller
/// owned and is never part of a newly authored plan.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeTacticalPlanStepDraft {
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
        description = "Concrete repository-relative file paths to create or modify; never inputs merely read. May be empty for read-only work. Files only, never directories: no trailing slash, absolute path, backslash, empty component, '.' component, or '..' component."
    )]
    pub expected_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(
        with = "Vec<CumulativeCapabilityArea>",
        length(min = 1, max = MAX_COMPACT_PLAN_TOOL_ROUTE),
        description = "One or two stable capability areas. The controller selects and exposes the exact qualified action schemas when this step is active."
    )]
    pub tool_route: Vec<String>,
}

impl From<CumulativeTacticalPlanStepDraft> for CompactCodingPlanStepDraft {
    fn from(value: CumulativeTacticalPlanStepDraft) -> Self {
        Self {
            stable_id: value.stable_id,
            objective: value.objective,
            expected_artifacts: value.expected_artifacts,
            tool_route: value.tool_route,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeTacticalPlanSetRequest {
    #[schemars(length(min = MIN_COMPACT_PLAN_STEPS, max = MAX_COMPACT_PLAN_STEPS))]
    pub steps: Vec<CumulativeTacticalPlanStepDraft>,
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_STEP_ID_BYTES),
        regex(pattern = COMPACT_PLAN_STEP_ID_PATTERN),
        description = "One supplied execution-step stable_id. Unknown IDs normalize to the first ordered step. Use lowercase letters, digits, and underscores, never hyphens."
    )]
    pub active_step_id: String,
    /// Accepted only for exact replay of an older pending model turn. Current
    /// schemas omit this redundant field; the controller derives it from the
    /// active execution-step objective.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub next_action: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeTacticalPlanUpdateRequest {
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_STEP_ID_BYTES),
        regex(pattern = COMPACT_PLAN_STEP_ID_PATTERN),
        description = "Exact execution-step ID from work_capsule.current_step.id; never a strategic-stage ID. Use underscores, never hyphens."
    )]
    pub step_id: String,
    #[schemars(
        description = "Use completed after settled non-mutating work, or implemented after code/artifact work. Implemented needs mutation or changed-artifact evidence. A blocked step resumes through in_progress; verification remains controller-owned."
    )]
    pub status: CompactPlanStepPhase,
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_STEP_ID_BYTES),
        regex(pattern = COMPACT_PLAN_STEP_ID_PATTERN),
        description = "Omit for automatic selection of the next unfinished step. Supply an execution-step ID only to reorder or resume; never a strategic-stage ID."
    )]
    pub next_active_step_id: Option<String>,
    /// Accepted only for exact replay of an older pending model turn. Current
    /// schemas omit this redundant field; the controller derives it from the
    /// retained execution plan and owns the terminal-stage transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub next_action: Option<String>,
    #[schemars(
        with = "Option<Vec<CumulativeCapabilityArea>>",
        length(min = 1, max = 2),
        description = "Optional replacement of the selected next step's one or two stable capability areas. The controller selects exact qualified actions."
    )]
    pub active_tool_route: Option<Vec<String>>,
    #[schemars(
        length(min = 1, max = MAX_COMPACT_PLAN_BLOCKER_BYTES),
        description = "Compact single-line blocker; surrounding whitespace is normalized by the controller; maximum 96 UTF-8 bytes."
    )]
    pub blocker: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeTacticalPlanReadRequest {}

#[must_use]
pub fn tactical_plan_control_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: STRATEGY_SET_TOOL.into(),
            description: "Create the initial high-level strategy_plan with stage objectives and acceptance criteria, without commands or tool names. Success exposes plan.set for the active stage's execution steps.".into(),
            input_schema: serde_json::to_value(schema_for!(CumulativeStrategicPlanSetRequest))
                .expect("strategic plan set schema serializes"),
        },
        ToolDefinition {
            name: STRATEGY_ADVANCE_TOOL.into(),
            description: "Advance from the settled active strategy stage to another retained stage. Success clears its execution_plan; call plan.set for the new stage.".into(),
            input_schema: serde_json::to_value(schema_for!(CumulativeStrategicPlanAdvanceRequest))
                .expect("strategic plan advance schema serializes"),
        },
        ToolDefinition {
            name: PLAN_SET_TOOL.into(),
            description: "Create execution_plan for the active strategy stage only. Group related reads, edits, or checks into outcome steps with advisory capability areas in tool_route. Strategy stages and execution steps use separate namespaces. Use catalog.search for temporary inspection or repair within a step.".into(),
            input_schema: serde_json::to_value(schema_for!(CumulativeTacticalPlanSetRequest))
                .expect("tactical plan set schema serializes"),
        },
        ToolDefinition {
            name: PLAN_UPDATE_TOOL.into(),
            description: "Update the current execution step after its objective is satisfied or changed. Use catalog.search for temporary inspection, repair, or reruns within that objective. The controller derives the next action and advances settled steps. When enabled, settling the final stage requests completion review; verification stays controller-owned.".into(),
            input_schema: serde_json::to_value(schema_for!(CumulativeTacticalPlanUpdateRequest))
                .expect("tactical plan update schema serializes"),
        },
        ToolDefinition {
            name: PLAN_READ_TOOL.into(),
            description: "Read the current compact advisory plan and controller-derived status without changing it.".into(),
            input_schema: serde_json::to_value(schema_for!(CumulativeTacticalPlanReadRequest))
                .expect("tactical plan read schema serializes"),
        },
    ]
}

#[must_use]
pub fn tactical_plan_control_definition(name: &str) -> Option<ToolDefinition> {
    tactical_plan_control_definitions()
        .into_iter()
        .find(|definition| definition.name == name)
}

#[must_use]
pub fn is_tactical_plan_tool(name: &str) -> bool {
    matches!(
        name,
        STRATEGY_SET_TOOL
            | STRATEGY_ADVANCE_TOOL
            | PLAN_SET_TOOL
            | PLAN_UPDATE_TOOL
            | PLAN_READ_TOOL
    )
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeTacticalPlanOperation {
    StrategySet,
    StrategyAdvance,
    Set,
    Update,
}



#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeTacticalPlanModelOrigin {
    pub model_turn_id: ModelTurnId,
    pub call_id: MessageId,
    pub operation: CumulativeTacticalPlanOperation,
    pub arguments_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeTacticalPlanRecord {
    pub version: u16,
    pub event_id: EventId,
    pub scope: CumulativeTacticalPlanScope,
    pub plan: CompactCodingPlan,
    pub previous_record_sha256: Option<Sha256Digest>,
    pub model_origin: Option<CumulativeTacticalPlanModelOrigin>,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CumulativeTacticalPlanReceipt {
    pub record: CumulativeTacticalPlanRecord,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bytes: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HeadPointer {
    version: u16,
    record_sha256: Sha256Digest,
    record_bytes: u64,
}

pub struct CumulativeTacticalPlanStore {
    root: PathBuf,
    #[cfg(windows)]
    native_root: local_ai_host::filesystem::Root,
}

impl CumulativeTacticalPlanStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, CumulativeTacticalPlanError> {
        let root = root.as_ref().to_path_buf();
        if !root.is_absolute() || root == Path::new("/") {
            return Err(CumulativeTacticalPlanError::InvalidRoot);
        }
        match fs::symlink_metadata(&root) {
            Ok(_) => validate_private_directory(&root)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                local_ai_host::private_fs::create_directory(&root)?;
                sync_directory(
                    root.parent()
                        .ok_or(CumulativeTacticalPlanError::InvalidRoot)?,
                )?;
                validate_private_directory(&root)?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            #[cfg(windows)]
            native_root: local_ai_host::filesystem::Root::open(&root)?,
            root: root.canonicalize()?,
        })
    }

    pub fn load(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeTacticalPlanScope,
    ) -> Result<Option<CumulativeTacticalPlanReceipt>, CumulativeTacticalPlanError> {
        validate_scope(scope)?;
        let path = self.head_path(scope.workbench_id);
        let pointer = match fs::symlink_metadata(&path) {
            Ok(_) => {
                validate_private_file(&path)?;
                serde_json::from_slice::<HeadPointer>(&read_bounded(&path, MAX_RECORD_BYTES)?)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        validate_pointer(&pointer)?;
        let bytes = evidence.read_verified(
            pointer.record_sha256,
            pointer.record_bytes,
            MAX_RECORD_BYTES,
        )?;
        let record: CumulativeTacticalPlanRecord = serde_json::from_slice(&bytes)?;
        validate_record(&record, scope)?;
        let receipt = CumulativeTacticalPlanReceipt {
            record,
            evidence_sha256: pointer.record_sha256,
            evidence_bytes: pointer.record_bytes,
        };
        // Ordinary prompt assembly is latency-sensitive. Validate the head and
        // its immediate content-addressed predecessor here; the platform health
        // check walks the complete chain.
        validate_immediate_predecessor(evidence, &receipt.record)?;
        Ok(Some(receipt))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeTacticalPlanScope,
        event_id: EventId,
        expected_previous_record_sha256: Option<Sha256Digest>,
        plan: CompactCodingPlan,
        model_origin: Option<CumulativeTacticalPlanModelOrigin>,
        occurred_at_ms: i64,
    ) -> Result<CumulativeTacticalPlanReceipt, CumulativeTacticalPlanError> {
        validate_scope(scope)?;
        plan.verify_integrity()?;
        if !event_id.is_v7() || occurred_at_ms < 0 || plan.task_sha256 != scope.task_sha256 {
            return Err(CumulativeTacticalPlanError::InvalidRecord);
        }
        if let Some(origin) = model_origin
            && (!origin.model_turn_id.is_v7()
                || !origin.call_id.is_v7()
                || origin.arguments_sha256 == zero_digest())
        {
            return Err(CumulativeTacticalPlanError::InvalidRecord);
        }
        let current = self.load(evidence, scope)?;
        if let Some(current) = &current
            && current.record.event_id == event_id
        {
            if current.record.plan == plan
                && current.record.model_origin == model_origin
                && current.record.occurred_at_ms == occurred_at_ms
            {
                return Ok(current.clone());
            }
            return Err(CumulativeTacticalPlanError::IdentityConflict);
        }
        if current.as_ref().map(|receipt| receipt.evidence_sha256)
            != expected_previous_record_sha256
        {
            return Err(CumulativeTacticalPlanError::StaleRevision);
        }
        let expected_revision = match &current {
            Some(receipt) => receipt
                .record
                .plan
                .revision
                .checked_add(1)
                .ok_or(CumulativeTacticalPlanError::RevisionOverflow)?,
            None => 1,
        };
        if plan.revision != expected_revision
            || current
                .as_ref()
                .is_some_and(|receipt| occurred_at_ms < receipt.record.occurred_at_ms)
        {
            return Err(CumulativeTacticalPlanError::StaleRevision);
        }
        let mut record = CumulativeTacticalPlanRecord {
            version: STORE_VERSION,
            event_id,
            scope: scope.clone(),
            plan,
            previous_record_sha256: expected_previous_record_sha256,
            model_origin,
            occurred_at_ms,
            integrity_sha256: zero_digest(),
        };
        record.integrity_sha256 = record_digest(&record)?;
        let bytes = serde_json::to_vec(&record)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(CumulativeTacticalPlanError::RecordTooLarge);
        }
        let retained = evidence.put_bytes(&bytes)?;
        if retained.bytes != bytes.len() as u64 {
            return Err(CumulativeTacticalPlanError::IntegrityMismatch);
        }
        let pointer = HeadPointer {
            version: STORE_VERSION,
            record_sha256: retained.sha256,
            record_bytes: retained.bytes,
        };
        self.write_head(scope.workbench_id, &pointer)?;
        Ok(CumulativeTacticalPlanReceipt {
            record,
            evidence_sha256: retained.sha256,
            evidence_bytes: retained.bytes,
        })
    }

    pub fn integrity_check(
        &self,
        evidence: &EvidenceStore,
    ) -> Result<usize, CumulativeTacticalPlanError> {
        let mut count = 0_usize;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or(CumulativeTacticalPlanError::IntegrityMismatch)?;
            if name.starts_with('.') && file_type.is_file() {
                continue;
            }
            let workbench = name
                .strip_prefix("workbench-")
                .and_then(|name| name.strip_suffix(".json"))
                .ok_or(CumulativeTacticalPlanError::IntegrityMismatch)?;
            let workbench_id = uuid::Uuid::parse_str(workbench)
                .map(WorkbenchId::from_uuid)
                .map_err(|_| CumulativeTacticalPlanError::IntegrityMismatch)?;
            let path = entry.path();
            if !file_type.is_file() {
                return Err(CumulativeTacticalPlanError::IntegrityMismatch);
            }
            validate_private_file(&path)?;
            let pointer: HeadPointer =
                serde_json::from_slice(&read_bounded(&path, MAX_RECORD_BYTES)?)?;
            validate_pointer(&pointer)?;
            let bytes = evidence.read_verified(
                pointer.record_sha256,
                pointer.record_bytes,
                MAX_RECORD_BYTES,
            )?;
            let record: CumulativeTacticalPlanRecord = serde_json::from_slice(&bytes)?;
            if record.scope.workbench_id != workbench_id {
                return Err(CumulativeTacticalPlanError::IntegrityMismatch);
            }
            validate_record(&record, &record.scope)?;
            validate_history(
                evidence,
                &CumulativeTacticalPlanReceipt {
                    record,
                    evidence_sha256: pointer.record_sha256,
                    evidence_bytes: pointer.record_bytes,
                },
            )?;
            count = count.saturating_add(1);
        }
        Ok(count)
    }

    fn head_path(&self, workbench_id: WorkbenchId) -> PathBuf {
        self.root.join(format!("workbench-{workbench_id}.json"))
    }

    fn write_head(
        &self,
        workbench_id: WorkbenchId,
        pointer: &HeadPointer,
    ) -> Result<(), CumulativeTacticalPlanError> {
        let mut bytes = serde_json::to_vec(pointer)?;
        bytes.push(b'\n');
        #[cfg(unix)]
        {
        let mut staging = NamedTempFile::new_in(&self.root)?;
        staging.as_file_mut().write_all(&bytes)?;
        staging.as_file_mut().sync_all()?;
        staging
            .persist(self.head_path(workbench_id))
            .map_err(|error| error.error)?;
        sync_directory(&self.root)?;
        }
        #[cfg(windows)]
        crate::private_state::atomic_pointer(&self.native_root, &format!("workbench-{workbench_id}.json"), &bytes)?;
        validate_private_file(&self.head_path(workbench_id))
    }
}

fn validate_scope(scope: &CumulativeTacticalPlanScope) -> Result<(), CumulativeTacticalPlanError> {
    if !scope.workbench_id.is_v7()
        || !scope.task_id.is_v7()
        || !scope.plan_id.is_v7()
        || scope.plan_revision == 0
        || scope.plan_integrity_sha256 == zero_digest()
        || !scope.node_id.is_v7()
        || scope.task_sha256 == zero_digest()
    {
        return Err(CumulativeTacticalPlanError::InvalidRecord);
    }
    Ok(())
}

fn validate_record(
    record: &CumulativeTacticalPlanRecord,
    scope: &CumulativeTacticalPlanScope,
) -> Result<(), CumulativeTacticalPlanError> {
    if record.version != STORE_VERSION
        || !record.event_id.is_v7()
        || &record.scope != scope
        || record.plan.revision == 0
        || record.occurred_at_ms < 0
        || record.integrity_sha256 != record_digest(record)?
        || record.model_origin.is_some_and(|origin| {
            !origin.model_turn_id.is_v7()
                || !origin.call_id.is_v7()
                || origin.arguments_sha256 == zero_digest()
        })
    {
        return Err(CumulativeTacticalPlanError::IntegrityMismatch);
    }
    record.plan.verify_integrity()?;
    Ok(())
}

fn validate_history(
    evidence: &EvidenceStore,
    head: &CumulativeTacticalPlanReceipt,
) -> Result<(), CumulativeTacticalPlanError> {
    let scope = &head.record.scope;
    let mut current_sha256 = head.evidence_sha256;
    let mut current = head.record.clone();
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_HISTORY_RECORDS {
        if !seen.insert(current_sha256) {
            return Err(CumulativeTacticalPlanError::IntegrityMismatch);
        }
        let Some(previous_sha256) = current.previous_record_sha256 else {
            return if current.plan.revision == 1 {
                Ok(())
            } else {
                Err(CumulativeTacticalPlanError::IntegrityMismatch)
            };
        };
        let receipt = evidence.verify(previous_sha256)?;
        if receipt.bytes == 0 || receipt.bytes > MAX_RECORD_BYTES {
            return Err(CumulativeTacticalPlanError::RecordTooLarge);
        }
        let bytes = evidence.read_verified(previous_sha256, receipt.bytes, MAX_RECORD_BYTES)?;
        let previous: CumulativeTacticalPlanRecord = serde_json::from_slice(&bytes)?;
        validate_record(&previous, scope)?;
        if previous.plan.revision.checked_add(1) != Some(current.plan.revision)
            || previous.occurred_at_ms > current.occurred_at_ms
        {
            return Err(CumulativeTacticalPlanError::IntegrityMismatch);
        }
        current_sha256 = previous_sha256;
        current = previous;
    }
    Err(CumulativeTacticalPlanError::HistoryTooLong)
}

fn validate_immediate_predecessor(
    evidence: &EvidenceStore,
    current: &CumulativeTacticalPlanRecord,
) -> Result<(), CumulativeTacticalPlanError> {
    let Some(previous_sha256) = current.previous_record_sha256 else {
        return if current.plan.revision == 1 {
            Ok(())
        } else {
            Err(CumulativeTacticalPlanError::IntegrityMismatch)
        };
    };
    let receipt = evidence.verify(previous_sha256)?;
    if receipt.bytes == 0 || receipt.bytes > MAX_RECORD_BYTES {
        return Err(CumulativeTacticalPlanError::RecordTooLarge);
    }
    let bytes = evidence.read_verified(previous_sha256, receipt.bytes, MAX_RECORD_BYTES)?;
    let previous: CumulativeTacticalPlanRecord = serde_json::from_slice(&bytes)?;
    validate_record(&previous, &current.scope)?;
    if previous.plan.revision.checked_add(1) != Some(current.plan.revision)
        || previous.occurred_at_ms > current.occurred_at_ms
    {
        return Err(CumulativeTacticalPlanError::IntegrityMismatch);
    }
    Ok(())
}

fn record_digest(record: &CumulativeTacticalPlanRecord) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = record.clone();
    unsigned.integrity_sha256 = zero_digest();
    Ok(Sha256Digest::hash(&serde_json::to_vec(&unsigned)?))
}

fn validate_pointer(pointer: &HeadPointer) -> Result<(), CumulativeTacticalPlanError> {
    if pointer.version != STORE_VERSION
        || pointer.record_sha256 == zero_digest()
        || pointer.record_bytes == 0
        || pointer.record_bytes > MAX_RECORD_BYTES
    {
        return Err(CumulativeTacticalPlanError::IntegrityMismatch);
    }
    Ok(())
}

#[cfg(unix)]
fn validate_private_directory(path: &Path) -> Result<(), CumulativeTacticalPlanError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(CumulativeTacticalPlanError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(unix)]
fn validate_private_file(path: &Path) -> Result<(), CumulativeTacticalPlanError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(CumulativeTacticalPlanError::UnsafeStateObject);
    }
    Ok(())
}

fn read_bounded(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>, CumulativeTacticalPlanError> {
    let mut bytes = Vec::new();
    #[cfg(unix)]
    let file = File::open(path)?;
    #[cfg(windows)]
    let file = crate::private_state::open_read(path)?;
    file.take(maximum_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum_bytes {
        return Err(CumulativeTacticalPlanError::RecordTooLarge);
    }
    Ok(bytes)
}

fn sync_directory(path: &Path) -> Result<(), CumulativeTacticalPlanError> {
    local_ai_host::private_fs::sync_directory(path)?;
    Ok(())
}

#[cfg(windows)]
fn validate_private_directory(path: &Path) -> Result<(), CumulativeTacticalPlanError> {
    if !local_ai_host::is_canonical_path(path)? || !local_ai_host::private_fs::is_owner_private(path)? {
        return Err(CumulativeTacticalPlanError::UnsafeStateObject);
    }
    local_ai_host::filesystem::Root::open(path)?;
    Ok(())
}
#[cfg(windows)]
fn validate_private_file(path: &Path) -> Result<(), CumulativeTacticalPlanError> {
    crate::private_state::open_read(path).map_err(|_| CumulativeTacticalPlanError::UnsafeStateObject)?;
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum CumulativeTacticalPlanError {
    #[error("tactical-plan store root is invalid")]
    InvalidRoot,
    #[error("tactical-plan record is invalid")]
    InvalidRecord,
    #[error("tactical-plan state is stale")]
    StaleRevision,
    #[error("tactical-plan revision overflowed")]
    RevisionOverflow,
    #[error("tactical-plan event identity was reused for different state")]
    IdentityConflict,
    #[error("tactical-plan state failed integrity verification")]
    IntegrityMismatch,
    #[error("tactical-plan record exceeds its hard size bound")]
    RecordTooLarge,
    #[error("tactical-plan history exceeds its hard record-count bound")]
    HistoryTooLong,
    #[error("tactical-plan state object is not a private regular file or directory")]
    UnsafeStateObject,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    CompactPlan(#[from] CompactCodingPlanError),
}

#[cfg(test)]
#[path = "completion_plan_reopen_tests.rs"]
mod completion_plan_reopen_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_controller::{
        CompactCodingPlanFacts, CompactPlanActionEffect, MAX_COMPACT_PLAN_ARTIFACT_PATH_BYTES,
        MAX_COMPACT_PLAN_EXPECTED_ARTIFACTS, MAX_COMPACT_PLAN_OBJECTIVE_BYTES,
    };
    use std::collections::BTreeMap;

    #[test]
    fn strategy_set_is_bounded_and_cannot_embed_execution_tools() {
        let definition =
            tactical_plan_control_definition(STRATEGY_SET_TOOL).expect("strategy.set tool");
        assert!(definition.description.contains("high-level"));
        let stages = &definition.input_schema["properties"]["stages"];
        assert_eq!(stages["minItems"], serde_json::json!(2));
        assert_eq!(
            stages["maxItems"],
            serde_json::json!(MAX_STRATEGIC_PLAN_STAGES)
        );
        let schema = serde_json::to_string(&definition.input_schema).expect("schema JSON");
        assert!(!schema.contains("tool_route"));
        assert!(!schema.contains("expected_artifacts"));
        let validator = local_ai_core::ToolSchemaValidator::compile(
            &definition.input_schema,
            local_ai_core::ToolSchemaLimits::default(),
        )
        .expect("strategy.set schema compiles");
        validator
            .validate(&serde_json::json!({
                "stages": [
                    {
                        "stable_id": "understand",
                        "objective": "Ground the required behavior",
                        "acceptance_criterion": "Required inputs and outputs are known"
                    },
                    {
                        "stable_id": "deliver",
                        "objective": "Build and verify the project",
                        "acceptance_criterion": "All requested behavior passes verification"
                    }
                ],
                "active_stage_id": "understand"
            }))
            .expect("valid bounded strategy");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn plan_set_schema_and_description_forbid_directory_artifacts() {
        let definition = tactical_plan_control_definition(PLAN_SET_TOOL).expect("plan.set tool");
        let schema_text = serde_json::to_string(&definition.input_schema).expect("schema JSON");
        assert!(schema_text.contains("Concrete repository-relative file paths"));
        assert!(schema_text.contains("no trailing slash"));
        let artifacts = &definition.input_schema["$defs"]["CumulativeTacticalPlanStepDraft"]["properties"]
            ["expected_artifacts"];
        let artifact_description = artifacts["description"].as_str().unwrap();
        assert!(artifact_description.contains("never directories"));
        assert!(artifact_description.contains("empty for read-only"));
        assert!(artifact_description.contains("never inputs merely read"));
        assert!(definition.description.contains("separate namespaces"));
        assert!(schema_text.contains(COMPACT_PLAN_STEP_ID_PATTERN));
        assert!(schema_text.contains("never hyphens"));

        let step_id_schema = &definition.input_schema["$defs"]["CumulativeTacticalPlanStepDraft"]["properties"]
            ["stable_id"];
        assert_eq!(
            step_id_schema["pattern"],
            serde_json::json!(COMPACT_PLAN_STEP_ID_PATTERN)
        );
        assert_eq!(
            step_id_schema["maxLength"],
            serde_json::json!(MAX_COMPACT_PLAN_STEP_ID_BYTES)
        );
        let active_id_schema = &definition.input_schema["properties"]["active_step_id"];
        assert_eq!(
            active_id_schema["pattern"],
            serde_json::json!(COMPACT_PLAN_STEP_ID_PATTERN)
        );
        let steps_schema = &definition.input_schema["properties"]["steps"];
        assert_eq!(
            steps_schema["minItems"],
            serde_json::json!(MIN_COMPACT_PLAN_STEPS)
        );
        assert_eq!(
            steps_schema["maxItems"],
            serde_json::json!(MAX_COMPACT_PLAN_STEPS)
        );
        let draft_schema =
            &definition.input_schema["$defs"]["CumulativeTacticalPlanStepDraft"]["properties"];
        assert_eq!(draft_schema["objective"]["minLength"], serde_json::json!(1));
        assert_eq!(
            draft_schema["objective"]["maxLength"],
            serde_json::json!(MAX_COMPACT_PLAN_OBJECTIVE_BYTES)
        );
        assert_eq!(
            draft_schema["expected_artifacts"]["maxItems"],
            serde_json::json!(MAX_COMPACT_PLAN_EXPECTED_ARTIFACTS)
        );
        assert_eq!(
            draft_schema["expected_artifacts"]["items"]["maxLength"],
            serde_json::json!(MAX_COMPACT_PLAN_ARTIFACT_PATH_BYTES)
        );
        assert!(
            definition.input_schema["properties"]
                .get("next_action")
                .is_none()
        );

        let validator = local_ai_core::ToolSchemaValidator::compile(
            &definition.input_schema,
            local_ai_core::ToolSchemaLimits::default(),
        )
        .expect("plan.set schema compiles");
        validator
            .validate(&serde_json::json!({
                "steps": [{
                    "stable_id": "inspect_seed",
                    "objective": "Inspect the related seed evidence",
                    "expected_artifacts": [],
                    "tool_route": ["inspect"]
                }],
                "active_step_id": "inspect_seed"
            }))
            .expect("one coarse execution step is valid");
        assert!(
            validator
                .validate(&serde_json::json!({
                    "steps": [{
                        "stable_id": "write_source",
                        "objective": "Write the source",
                        "expected_artifacts": ["src/main.py"],
                        "tool_route": ["file.write"]
                    }],
                    "active_step_id": "write_source"
                }))
                .is_err(),
            "new plans expose stable capability areas, not provider-style action names"
        );
        let invalid = serde_json::json!({
            "steps": [
                {"stable_id": "main-entry", "objective": "write main", "expected_artifacts": ["src/main.py"]},
                {"stable_id": "verify", "objective": "run checks", "expected_artifacts": ["tests/test_main.py"]}
            ],
            "active_step_id": "main-entry"
        });
        assert!(validator.validate(&invalid).is_err());

        let oversized_objective = serde_json::json!({
            "steps": [
                {
                    "stable_id": "implement",
                    "objective": "x".repeat(MAX_COMPACT_PLAN_OBJECTIVE_BYTES + 1),
                    "expected_artifacts": ["src/main.py"]
                },
                {"stable_id": "verify", "objective": "run checks", "expected_artifacts": []}
            ],
            "active_step_id": "implement"
        });
        assert!(validator.validate(&oversized_objective).is_err());
    }

    #[test]
    fn plan_update_schema_advertises_every_step_id_constraint() {
        let definition = tactical_plan_control_definition(PLAN_UPDATE_TOOL).expect("plan.update");
        assert!(
            definition.input_schema["properties"]["step_id"]["description"]
                .as_str()
                .is_some_and(|description| description.contains("never hyphens"))
        );
        assert!(
            definition
                .description
                .contains("controller derives the next action")
        );
        for field in ["step_id", "next_active_step_id"] {
            let schema = &definition.input_schema["properties"][field];
            assert_eq!(
                schema["pattern"],
                serde_json::json!(COMPACT_PLAN_STEP_ID_PATTERN),
                "missing pattern for {field}"
            );
            assert_eq!(
                schema["maxLength"],
                serde_json::json!(MAX_COMPACT_PLAN_STEP_ID_BYTES),
                "missing maximum for {field}"
            );
        }
        assert!(
            definition.input_schema["properties"]
                .get("next_action")
                .is_none()
        );
        assert_eq!(
            definition.input_schema["properties"]["blocker"]["maxLength"],
            serde_json::json!(MAX_COMPACT_PLAN_BLOCKER_BYTES)
        );
        let validator = local_ai_core::ToolSchemaValidator::compile(
            &definition.input_schema,
            local_ai_core::ToolSchemaLimits::default(),
        )
        .expect("plan.update schema compiles");
        validator
            .validate(&serde_json::json!({
                "step_id": "inspect_seed",
                "status": "completed"
            }))
            .expect("current update needs only execution identity and status");
        validator
            .validate(&serde_json::json!({
                "step_id": "inspect_seed",
                "status": "completed",
                "active_tool_route": ["code", "run"]
            }))
            .expect("a bounded typed capability route is valid");
        assert!(
            validator
                .validate(&serde_json::json!({
                    "step_id": "inspect_seed",
                    "status": "completed",
                    "active_tool_route": ["draft.append"]
                }))
                .is_err(),
            "plan updates must not advertise exact action names"
        );
        assert!(
            validator
                .validate(&serde_json::json!({
                    "step_id": "inspect_seed",
                    "status": "completed",
                    "next_action": "implement the project"
                }))
                .is_err(),
            "fresh turns must not receive the retired ambiguous field"
        );
        let replay: CumulativeTacticalPlanUpdateRequest =
            serde_json::from_value(serde_json::json!({
                "step_id": "inspect_seed",
                "status": "completed",
                "next_action": "implement the project"
            }))
            .expect("an exact older pending call remains parseable");
        assert_eq!(replay.next_action.as_deref(), Some("implement the project"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn durable_plan_preserves_history_and_exact_model_replay() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeTacticalPlanStore::open(root.path().join("plans")).expect("store");
        let scope = CumulativeTacticalPlanScope {
            workbench_id: WorkbenchId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"durable plan"),
            node_id: PlanNodeId::new(),
            task_sha256: Sha256Digest::hash(b"owner goal"),
        };
        let facts = CompactCodingPlanFacts {
            workspace_revision: Sha256Digest::hash(b"workspace-1"),
            artifacts: BTreeMap::new(),
        };
        let mut plan = CompactCodingPlan::new(scope.task_sha256);
        plan.set_plan(
            vec![
                CompactCodingPlanStepDraft {
                    stable_id: "wire".into(),
                    objective: "Wire the retained architecture".into(),
                    expected_artifacts: vec!["src/lib.rs".into()],
                    tool_route: vec!["draft.append".into()],
                },
                CompactCodingPlanStepDraft {
                    stable_id: "verify".into(),
                    objective: "Verify the cumulative path".into(),
                    expected_artifacts: vec!["tests/wiring.rs".into()],
                    tool_route: vec!["process.run".into()],
                },
            ],
            "wire".into(),
            "inspect the active runner".into(),
            &facts,
        )
        .expect("initial plan");
        let call_id = MessageId::new();
        let origin = CumulativeTacticalPlanModelOrigin {
            model_turn_id: ModelTurnId::new(),
            call_id,
            operation: CumulativeTacticalPlanOperation::Set,
            arguments_sha256: Sha256Digest::hash(b"arguments"),
        };
        let event_id = EventId::from_uuid(call_id.as_uuid());
        let first = store
            .commit(
                &evidence,
                &scope,
                event_id,
                None,
                plan.clone(),
                Some(origin),
                10,
            )
            .expect("first commit");
        let replay = store
            .commit(
                &evidence,
                &scope,
                event_id,
                None,
                plan.clone(),
                Some(origin),
                10,
            )
            .expect("exact replay");
        assert_eq!(replay.evidence_sha256, first.evidence_sha256);

        plan.record_action("file.replace", "passed", CompactPlanActionEffect::Mutation)
            .expect("record mutation");
        let live_handoff = plan
            .handoff_note(&facts)
            .expect("derive action-aware handoff")
            .expect("active plan handoff");
        assert_eq!(live_handoff.step_id, "wire");
        assert_eq!(live_handoff.last_action, "file.replace");
        assert_eq!(live_handoff.result, "passed");
        assert_eq!(live_handoff.next_action, "inspect the active runner");
        let second = store
            .commit(
                &evidence,
                &scope,
                EventId::new(),
                Some(first.evidence_sha256),
                plan,
                None,
                11,
            )
            .expect("second commit");
        assert_eq!(
            second.record.previous_record_sha256,
            Some(first.evidence_sha256)
        );
        let reopened = store
            .load(&evidence, &scope)
            .expect("reload")
            .expect("reopened plan");
        assert_eq!(reopened, second);
        let reopened_handoff = reopened
            .record
            .plan
            .handoff_note(&facts)
            .expect("reopened handoff");
        assert_eq!(reopened_handoff, Some(live_handoff));
        assert_eq!(store.integrity_check(&evidence).expect("integrity"), 1);

        let predecessor = evidence
            .verify(first.evidence_sha256)
            .expect("predecessor evidence");
        fs::remove_file(predecessor.path).expect("remove temporary predecessor");
        assert!(store.load(&evidence, &scope).is_err());
        assert!(store.integrity_check(&evidence).is_err());
    }
}
