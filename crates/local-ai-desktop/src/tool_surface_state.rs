//! Exact retained tool-surface data, independent of registry/runtime ownership.
//! Field order, defaults and strict validation are preserved for pending turns.
use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, Sha256Digest, StageIssueId, TaskId};
use local_ai_tools::{DynamicCatalogState, ToolName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const CUMULATIVE_TOOL_SURFACE_STATE_VERSION: u16 = 32;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeToolSurfaceScope {
    pub owner_id: OwnerId,
    pub task_id: TaskId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelWorkArea {
    Inspect,
    Code,
    Run,
    Research,
    Browser,
    Git,
    Docs,
    Secrets,
    Artifacts,
}

/// Compact controller-observed feedback for adaptive routing. This is an
/// executed and settled action, not a model claim or an inferred reward.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SettledToolOutcome {
    pub tool: ToolName,
    pub passed: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TacticalPlanToolMode {
    /// Version-one restart state presented both mutations. Retaining this mode
    /// allows an already-pending turn to replay its exact historical schema.
    #[default]
    LegacyBoth,
    StrategySet,
    StrategyAdvance,
    Set,
    /// The latest durable plan change already supplied the exact status and
    /// next action. No plan tool is useful until a real work action settles.
    Act,
    Update,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomaticToolDiscovery {
    pub intent_sha256: Sha256Digest,
    pub catalog_revision: u64,
    pub result: Value,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
// These independent retained flags coexist; replacing them with an exclusive
// state would change the historical pending-request contract.
#[allow(clippy::struct_excessive_bools)]
pub struct CumulativeModelToolSurfaceState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeated_action: Option<RepeatedAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_tool_schemas: Option<RequestedToolSchemas>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_tool_slot: Option<SingleToolSlot>,
    pub version: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub owner_monitored: bool,
    /// Owner-selected temporary pause; absent historical states keep checklist enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub checklist_disabled: bool,
    /// Exact pending-turn availability; fresh turns rebind from the durable plan.
    /// None preserves the tool surface of historical requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_plan_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_availability: Option<crate::cumulative_goal_control::GoalToolAvailability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_availability: Option<local_ai_core::tool_owned_state::ToolResourceAvailability>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub observed_worker_results: std::collections::BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub finished_worker_receipts: BTreeMap<String, Sha256Digest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worker_lifecycle_events: Vec<Value>,
    pub scope: CumulativeToolSurfaceScope,
    pub catalog_integrity_sha256: Sha256Digest,
    pub dynamic_catalog: DynamicCatalogState,
    #[serde(default)]
    pub tactical_plan_tool_mode: TacticalPlanToolMode,
    /// Controller-required correction support retained with the exact pending
    /// tool surface. Fresh turns derive it again from the durable correction.
    /// Omission preserves historical pending requests byte-for-byte.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub controller_replan_required: bool,
    /// Exact action schema selected by the immediately preceding successful
    /// discovery call. While present, the next model request exposes this tool
    /// and, only for a search with deferred results, `catalog.load`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_discovery_tool: Option<ToolName>,
    /// Alternate discovery control retained beside a pending recommendation.
    /// Through version eighteen this exposes `catalog.load` for a deferred
    /// result. Current sessions expose `catalog.search` instead, so only one
    /// exact action schema is shown and the model may replace it by clarifying
    /// the desired operation. A controller-recommended recoverable file route
    /// uses the same refreshable shape. The serialized field name is retained
    /// for exact restart compatibility.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub post_discovery_allows_load: bool,
    /// Controller-ranked exact action choices for the model's immediately
    /// preceding compact work-area selection. Current adaptive surfaces expose
    /// at most three native schemas; historical discovery state remains
    /// separate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routed_tools: Vec<ToolName>,
    /// Model-selected area behind `routed_tools`. Version fifteen uses this to
    /// distinguish a leased information route from a one-shot mutation route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routed_work_area: Option<ModelWorkArea>,
    /// True after the first action of a leased information route was proposed.
    /// The first turn remains a narrow exact handoff; later turns also expose
    /// `work.select` so the model can leave the lease without guessing tools.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub routed_action_consumed: bool,
    /// True only for a controller-resolved route retained on the active plan
    /// step. After a real action settles, plan.update remains available beside
    /// this route so the model can advance the step without rediscovery.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub plan_bound_route: bool,
    /// Current model-authored plan areas waiting for one model-directed
    /// `work.select` query. Version seventeen retains the semantic area rather
    /// than freezing a keyword-ranked action at plan creation time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plan_bound_work_areas: Vec<ModelWorkArea>,
    /// Recent exact action outcomes observed by the controller. Version
    /// seventeen keeps this bounded run-local evidence so the broker can avoid
    /// repeating a just-successful information action without pretending that
    /// an execution failure proves the selected tool was semantically wrong.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_settled_tool_outcomes: Vec<SettledToolOutcome>,
    /// One controller-bound implementation finding (or historical failure). Its
    /// body remains in the durable issue ledger until `stage.issue` pulls it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_stage_issue_id: Option<StageIssueId>,
    /// The pending issue whose complete retained body was successfully pulled.
    /// Current surfaces replace the read-only control with an update-only
    /// schema so an empty repeated get cannot become a no-progress loop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspected_stage_issue_id: Option<StageIssueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic_discovery: Option<AutomaticToolDiscovery>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedToolSchemas {
    /// Additive guidance lasts until the authoritative compaction frontier advances.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub permanent_guidance: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_compacted_through: Option<u64>,
    /// Detailed research operation guidance; presentation only, never admission.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub research_guidance_operations: Vec<String>,
    /// Owner experiment: successful calls retain selection until replaced.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retain_until_replaced: bool,
    /// Owner-authorized live comparison, persisted across restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_unload_policy: Option<SuccessUnloadPolicy>,
    /// Persist presentation across restart without rewriting historical surfaces.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct_name_loading: bool,
    /// Fresh owner runs expose state-applicable goal controls without loading.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct_goal_controls: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct_plan_read: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_capacity: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<Option<ToolName>>,
    /// Opt-in comparison; historical surfaces retain explicit replacement.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub automatic_lru: bool,
    /// Owner-selected load-only recovery. Historical snapshots remain unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_load_on_miss: bool,
    /// Opt-in owner experiment: normal validated execution follows loading.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_execute_on_load: bool,
    /// Fresh turns allow explicit schema inspection alongside direct execution.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional_schema_loading: bool,
    /// Historical last transition, not a claim that its action succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_automatic_load: Option<serde_json::Value>,
    /// Oldest first. Loading an already-present tool is not a use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slot_recency: Vec<ToolName>,
    pub active: Vec<ToolName>,
    /// Advisory choices must not suppress discovery for the next operation.
    /// Absent historical metadata keeps existing requests deliberate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub automatic: Vec<ToolName>,
    /// Read/patch remain callable during an editing operation, across files.
    /// Absent historical metadata keeps the original per-call lifetime.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_patch_session: bool,
    /// A trusted file-read result returned another page in this operation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paged_file_read: bool,
    /// A successful browser operation opens a multi-call interaction. Keep the
    /// generic action schema until fresh resource state says no session is usable.
    /// Historical pending requests omit this continuation and replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub browser_session: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SuccessUnloadPolicy {
    Selective,
    All,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SingleToolSlot {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct_goal_controls: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct_plan_read: bool,
    pub selected: Option<ToolName>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RepeatedAction {
    pub tool: String,
    pub arguments_sha256: Sha256Digest,
    pub last_call_id: MessageId,
    pub consecutive_calls: u64,
}
