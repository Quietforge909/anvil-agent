//! Durable scope shared by session/checklist state and the retained plan store.
use local_ai_core::{PlanId, PlanNodeId, Sha256Digest, TaskId, WorkbenchId};
use serde::{Deserialize, Serialize};
pub const PLAN_READ_TOOL: &str = "plan.read";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeTacticalPlanScope {
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub task_sha256: Sha256Digest,
}
