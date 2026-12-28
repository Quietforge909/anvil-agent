//! Plan-bound discovery and proposal admission for the cumulative tool runtime.
//! Discovery never substitutes for the controller's pinned action execution.

pub use crate::tool_surface_state::CumulativeModelToolSurfaceState;
pub use crate::tool_surface_state::AutomaticToolDiscovery;
pub use crate::tool_surface_state::TacticalPlanToolMode;
pub use crate::tool_surface_state::SettledToolOutcome;
pub use crate::tool_surface_state::ModelWorkArea;
pub use crate::tool_surface_state::CumulativeToolSurfaceScope;
use crate::cumulative_catalog::{
    CumulativeCapabilityArea, CumulativeToolCapabilityEntry, CumulativeToolCatalog,
    CumulativeToolCatalogError, CumulativeToolCatalogPolicy, controller_owned_model_hidden_action,
    preferred_entry_action_names,
};
use crate::cumulative_checklist::CHECKLIST_TOOL;
use crate::cumulative_problems::PROBLEMS_TOOL;
use crate::cumulative_stage_issue::{
    STAGE_ISSUE_TOOL, STAGE_ISSUE_UPDATE_TOOL, is_stage_issue_tool,
};
use crate::cumulative_tactical_plan::{
    PLAN_SET_TOOL, PLAN_UPDATE_TOOL, STRATEGY_ADVANCE_TOOL, STRATEGY_SET_TOOL,
    tactical_plan_control_definitions,
};
use local_ai_controller::{CodingQualificationEnvironment, CodingVerifierStatus};
use local_ai_core::{
    MessageId, Sha256Digest, StageIssueId, ToolCallConstraint,
    ToolCallProposal,
};
#[cfg(test)]
use local_ai_core::{OwnerId, PlanId, PlanNodeId, TaskId};
use local_ai_memory::PlanToolFocus;
use local_ai_tools::{
    CATALOG_LOAD_TOOL, CATALOG_REQUEST_TOOL, CATALOG_SEARCH_TOOL, CatalogError, DRAFT_ABANDON_TOOL,
    DRAFT_APPEND_TOOL, DRAFT_BEGIN_TOOL, DRAFT_COMMIT_TOOL, DRAFT_INSPECT_TOOL, DRAFT_REBASE_TOOL,
    DynamicCatalogEnvironment, DynamicCatalogEnvironmentError, EffectClass,
    QualificationToolRuntime, ToolCatalog, ToolName, ToolSearchRequest,
};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[path = "cumulative_tool_surface/slots.rs"]
pub mod slots;
#[path = "cumulative_tool_surface/autoload.rs"]
mod autoload;
#[path = "cumulative_tool_surface/permanent.rs"]
pub mod permanent;
#[path = "cumulative_tool_surface/single.rs"]
mod single;
pub use single::SingleToolSlot;
#[path = "cumulative_tool_surface/requested.rs"]
mod requested;
pub use requested::RequestedToolSchemas;

const LEGACY_CUMULATIVE_TOOL_SURFACE_STATE_VERSION: u16 = 1;
const INITIALIZED_MODE_CUMULATIVE_TOOL_SURFACE_STATE_VERSION: u16 = 2;
const TACTICAL_ACT_CUMULATIVE_TOOL_SURFACE_STATE_VERSION: u16 = 3;
const POST_DISCOVERY_TOOL_STATE_VERSION: u16 = 4;
const DEFERRED_DISCOVERY_LOAD_STATE_VERSION: u16 = 5;
const COMPACT_WORK_INTERFACE_STATE_VERSION: u16 = 6;
const PLAN_ROUTE_REFINEMENT_STATE_VERSION: u16 = 7;
const HIERARCHICAL_PLAN_STATE_VERSION: u16 = 8;
const HIERARCHICAL_TRANSITION_STATE_VERSION: u16 = 9;
const HARD_PLAN_ROUTE_STATE_VERSION: u16 = 10;
const ADAPTIVE_PLAN_ROUTE_STATE_VERSION: u16 = 11;
const RESULT_GATED_TRANSITION_STATE_VERSION: u16 = 12;
const REVISABLE_ACTION_ROUTE_STATE_VERSION: u16 = 13;
const ONE_TURN_ACTION_ROUTE_STATE_VERSION: u16 = 14;
const LEASED_INFORMATION_ROUTE_STATE_VERSION: u16 = 15;
const CONTROLLER_OWNED_GIT_ROUTE_STATE_VERSION: u16 = 16;
pub const ADAPTIVE_TOOL_BROKER_STATE_VERSION: u16 = 17;
const MODEL_DIRECTED_DISCOVERY_STATE_VERSION: u16 = 18;
const REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION: u16 = 19;
const PULL_BASED_STAGE_ISSUE_STATE_VERSION: u16 = 20;
const STATE_AWARE_STAGE_ISSUE_STATE_VERSION: u16 = 21;
const AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION: u16 = 22;
const CACHE_BOUND_ACTION_SELECTION_STATE_VERSION: u16 = 23;
const RANKED_AUTOMATIC_RECOMMENDATIONS_STATE_VERSION: u16 = 24;
const IMPLEMENTATION_ISSUE_REPORT_STATE_VERSION: u16 = 25;
const UNIFIED_FILE_WRITE_STATE_VERSION: u16 = 26;
const SPLIT_CONTEXT_PROBLEMS_STATE_VERSION: u16 = 27;
const CHECKLIST_STATE_VERSION: u16 = 28;
pub const UNIFIED_TOOL_INTERFACE_STATE_VERSION: u16 = 29;
pub const GOAL_CONTROL_STATE_VERSION: u16 = 30;
const SINGLE_TOOL_SCHEMA_STATE_VERSION: u16 = 31;
const REQUESTED_TOOL_SCHEMA_STATE_VERSION: u16 = 32;
const NUMBERED_ARGUMENT_STATE_VERSION: u16 = 34;
const READABLE_ARGUMENT_STATE_VERSION: u16 = 35;
pub use crate::tool_surface_state::CUMULATIVE_TOOL_SURFACE_STATE_VERSION;
pub const CATALOG_AUTO_SEARCH_TOOL: &str = "catalog.auto_search";
pub use crate::tool_surface_config::direct_load_enabled;
pub use crate::tool_surface_config::auto_load_miss_enabled;
pub use crate::tool_surface_config::auto_execute_load_enabled;
/// Owner-selected automatic discovery count; never a model argument.
pub fn fixed_helper_recommendations() -> Option<usize> {
    if !cfg!(test) {
        return None;
    }
    match local_ai_core::tool_presentation::var("LOCAL_AI_FIXED_HELPER_RECOMMENDATIONS").as_deref() {
        Ok("1") => Some(1),
        Ok("5") => Some(5),
        _ => None,
    }
}

pub const WORK_SELECT_TOOL: &str = "work.select";
const MAX_RECENT_SETTLED_TOOL_OUTCOMES: usize = 8;

trait ModelWorkAreaBehavior { fn leases_across_actions(self) -> bool; }
impl ModelWorkAreaBehavior for ModelWorkArea {
    /// Information gathering commonly needs several observations before the
    /// model can safely mutate anything. Keep those routes available until the
    /// model explicitly selects another area; mutation routes remain one-shot.
    fn leases_across_actions(self) -> bool {
        matches!(self, Self::Inspect | Self::Research | Self::Browser)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelWorkSelectionRequest {
    pub area: ModelWorkArea,
    #[schemars(length(min = 1, max = 256))]
    pub outcome: String,
}

#[must_use]
pub fn work_selection_control_definition(name: &str) -> Option<local_ai_core::ToolDefinition> {
    (name == WORK_SELECT_TOOL).then(|| local_ai_core::ToolDefinition {
        name: WORK_SELECT_TOOL.into(),
        description: "Select a capability area and immediate outcome to load up to three tool schemas. Inspection, research and browser selections persist; mutation selections last one action. Select another area when needed; update the plan when its objective changes.".into(),
        input_schema: serde_json::to_value(schema_for!(ModelWorkSelectionRequest))
            .expect("work selection schema serializes"),
    })
}

/// An admitted model proposal, still requiring the live controller's schema,
/// capability, workspace, attempt and runtime checks before execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CumulativeDiscoveredToolProposal {
    pub call_id: MessageId,
    pub catalog_revision: u64,
    pub name: ToolName,
    pub arguments: Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CumulativeToolProposalDisposition {
    ControllerResult {
        result: Value,
    },
    ActionProposal {
        proposal: CumulativeDiscoveredToolProposal,
    },
}

/// Controller-bounded retrieval document shown to the isolated semantic
/// router. Full schemas and executable runtime handles remain in the catalog.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeSemanticToolCandidate {
    pub name: ToolName,
    pub title: String,
    pub summary: String,
    pub effects: Vec<EffectClass>,
    pub required_capabilities: Vec<String>,
    pub lexical_relevance_score: u32,
}

/// A small-model recommendation is advisory until the tool surface confirms
/// that the exact ID came from its current catalog-revision candidate set.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeSemanticToolSelection {
    pub tool: ToolName,
    pub additional_tools: Vec<ToolName>,
    pub evidence_sha256: Sha256Digest,
}

pub trait CumulativeSemanticToolSelector {
    fn bind_catalog(&mut self, _catalog: &ToolCatalog) {}

    fn temporarily_busy(&self) -> bool {
        false
    }

    fn select_tool(
        &mut self,
        catalog_revision: u64,
        query: &str,
        candidates: &[CumulativeSemanticToolCandidate],
        observed_at_ms: i64,
    ) -> Result<Option<CumulativeSemanticToolSelection>, String>;

    fn select_tools(
        &mut self,
        catalog_revision: u64,
        query: &str,
        candidates: &[CumulativeSemanticToolCandidate],
        maximum_recommendations: usize,
        observed_at_ms: i64,
    ) -> Result<Option<CumulativeSemanticToolSelection>, String> {
        if !(1..=32).contains(&maximum_recommendations) {
            return Err("automatic tool recommendation limit must be between one and 32".into());
        }
        self.select_tool(catalog_revision, query, candidates, observed_at_ms)
    }
}

#[allow(clippy::struct_excessive_bools)]
pub struct CumulativeModelToolSurface {
    repeated_action: Option<repeat::RepeatedAction>,
    requested_tool_schemas: Option<RequestedToolSchemas>,
    single_tool_slot: Option<SingleToolSlot>,
    state_version: u16,
    owner_monitored: bool,
    checklist_disabled: bool,
    execution_plan_ready: Option<bool>,
    goal_availability: Option<crate::cumulative_goal_control::GoalToolAvailability>,
    resource_availability: Option<local_ai_core::tool_owned_state::ToolResourceAvailability>,
    observed_worker_results: std::collections::BTreeSet<String>,
    finished_worker_receipts: BTreeMap<String, Sha256Digest>,
    worker_lifecycle_events: Vec<Value>,
    scope: CumulativeToolSurfaceScope,
    catalog_integrity_sha256: Sha256Digest,
    environment: DynamicCatalogEnvironment<ProposalAdmission>,
    tactical_plan_tool_mode: TacticalPlanToolMode,
    post_discovery_tool: Option<ToolName>,
    post_discovery_allows_load: bool,
    routed_tools: Vec<ToolName>,
    routed_work_area: Option<ModelWorkArea>,
    routed_action_consumed: bool,
    plan_bound_route: bool,
    plan_bound_work_areas: Vec<ModelWorkArea>,
    recent_settled_tool_outcomes: Vec<SettledToolOutcome>,
    pending_stage_issue_id: Option<StageIssueId>,
    inspected_stage_issue_id: Option<StageIssueId>,
    automatic_discovery: Option<AutomaticToolDiscovery>,
    capability_index: BTreeMap<ToolName, CumulativeToolCapabilityEntry>,
    /// Fresh runtime precondition bound before a model turn. This is not
    /// retained because a pending turn must replay its exact historical tool
    /// surface; fresh turns bind it again from the authoritative draft store.
    draft_append_ready: Option<bool>,
    /// Advisory retrieval preconditions, rebound from the worker checkpoint.
    /// Registered tools and manual discovery remain available.
    open_terminal_ready: Option<bool>,
    open_process_job_ready: Option<bool>,
    automatic_recommendation_limit: usize,
    /// Derived from the authoritative session correction for a fresh turn and
    /// retained with a pending surface for exact restart replay.
    controller_replan_required: bool,
}

impl CumulativeModelToolSurface {
    pub fn open(
        catalog: &CumulativeToolCatalog,
        scope: CumulativeToolSurfaceScope,
        focus: &PlanToolFocus,
    ) -> Result<Self, CumulativeToolSurfaceError> {
        catalog.verify(&CumulativeToolCatalogPolicy::retained_stage5())?;
        let focus = current_model_plan_focus(focus);
        let environment = DynamicCatalogEnvironment::new_with_plan_tool_focus(
            ProposalAdmission {
                unified_writer: true,
                unified_tool_interface: false,
                catalog: catalog.catalog().clone(),
                pending: None,
                allow_controller_owned_actions: false,
                draft_append_ready: None,
                unavailable_resources: BTreeSet::new(),
            },
            &scope.node_id.to_string(),
            &focus,
        )?;
        Ok(Self {
            repeated_action: None,
            requested_tool_schemas: None,
            single_tool_slot: None,
            state_version: CUMULATIVE_TOOL_SURFACE_STATE_VERSION,
            scope,
            catalog_integrity_sha256: catalog.receipt().integrity_sha256,
            environment,
            tactical_plan_tool_mode: TacticalPlanToolMode::StrategySet,
            post_discovery_tool: None,
            post_discovery_allows_load: false,
            routed_tools: Vec::new(),
            routed_work_area: None,
            routed_action_consumed: false,
            plan_bound_route: false,
            plan_bound_work_areas: Vec::new(),
            recent_settled_tool_outcomes: Vec::new(),
            pending_stage_issue_id: None,
            inspected_stage_issue_id: None,
            automatic_discovery: None,
            capability_index: catalog.receipt().capability_index.clone(),
            draft_append_ready: None,
            open_terminal_ready: None,
            open_process_job_ready: None,
            automatic_recommendation_limit: usize::from(cfg!(test)),
            controller_replan_required: false,
            owner_monitored: false,
            checklist_disabled: false,
            execution_plan_ready: None,
            goal_availability: None,
            resource_availability: None,
            observed_worker_results: Default::default(),
            finished_worker_receipts: BTreeMap::new(),
            worker_lifecycle_events: Vec::new(),
        })
    }

    pub fn restore(
        catalog: &CumulativeToolCatalog,
        scope: CumulativeToolSurfaceScope,
        focus: &PlanToolFocus,
        state: &CumulativeModelToolSurfaceState,
    ) -> Result<Self, CumulativeToolSurfaceError> {
        catalog.verify(&CumulativeToolCatalogPolicy::retained_stage5())?;
        if restart_state_is_invalid(state, &scope, &catalog.receipt().capability_index) {
            return Err(CumulativeToolSurfaceError::InvalidRestartState);
        }
        let mut environment = DynamicCatalogEnvironment::restore_with_plan_tool_focus(
            ProposalAdmission {
                unified_writer: state.version >= UNIFIED_FILE_WRITE_STATE_VERSION,
                unified_tool_interface: state.owner_monitored
                    && state.version >= UNIFIED_TOOL_INTERFACE_STATE_VERSION,
                catalog: catalog.catalog().clone(),
                pending: None,
                // Retained pending turns replay their exact historical tool
                // contract. Fresh turns upgrade below and hide receipt-bound
                // candidate lifecycle actions from the working model.
                allow_controller_owned_actions: state.version
                    < CONTROLLER_OWNED_GIT_ROUTE_STATE_VERSION,
                draft_append_ready: None,
                unavailable_resources: BTreeSet::new(),
            },
            &scope.node_id.to_string(),
            focus,
            &state.dynamic_catalog,
        )?;
        if state.post_discovery_tool.as_ref().is_some_and(|pending| {
            is_controller_tool(pending.as_str())
                || !environment
                    .tool_definitions()
                    .iter()
                    .any(|definition| definition.name == pending.as_str())
        }) {
            return Err(CumulativeToolSurfaceError::InvalidRestartState);
        }
        if state.version < REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION
            && state.post_discovery_allows_load
            && !environment.has_inactive_presented_tools()
        {
            return Err(CumulativeToolSurfaceError::InvalidRestartState);
        }
        if let Some(discovery) = &state.automatic_discovery
            && (state.version < AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION
                || discovery.catalog_revision != environment.runtime().catalog.revision()
                || discovery.result["discovery_mode"] != "automatic"
                || serde_json::to_vec(discovery)
                    .map_err(|_| CumulativeToolSurfaceError::InvalidRestartState)?
                    .len()
                    > 64 * 1024)
        {
            return Err(CumulativeToolSurfaceError::InvalidRestartState);
        }
        environment.runtime_mut().unavailable_resources = state.resource_availability.as_ref()
            .map(|state| state.unavailable_tools.keys().cloned().collect()).unwrap_or_default();
        let catalog_revision = environment.runtime().catalog.revision();
        if state.routed_tools.iter().any(|name| {
            is_controller_tool(name.as_str())
                || !environment.runtime().model_tool_admitted(name)
                || environment
                    .runtime()
                    .catalog
                    .tool_definition(catalog_revision, name)
                    .is_err()
        }) || state.requested_tool_schemas.as_ref().is_some_and(|pending| {
            pending.active.iter().any(|name| !is_controller_tool(name.as_str())
                && !(if pending.permanent_guidance {
                    environment.runtime().model_tool_contract_admitted(name)
                        && environment.runtime().catalog.tool_definition(catalog_revision,name).is_ok()
                } else { environment.runtime().model_tool_admitted(name) }))
        }) {
            return Err(CumulativeToolSurfaceError::InvalidRestartState);
        }
        Ok(Self {
            repeated_action: state.repeated_action.clone(),
            requested_tool_schemas: state.requested_tool_schemas.clone(),
            single_tool_slot: state.single_tool_slot.clone(),
            state_version: state.version,
            scope,
            catalog_integrity_sha256: catalog.receipt().integrity_sha256,
            environment,
            tactical_plan_tool_mode: state.tactical_plan_tool_mode,
            post_discovery_tool: state.post_discovery_tool.clone(),
            post_discovery_allows_load: state.post_discovery_allows_load,
            routed_tools: state.routed_tools.clone(),
            routed_work_area: state.routed_work_area,
            routed_action_consumed: state.routed_action_consumed,
            plan_bound_route: state.plan_bound_route,
            plan_bound_work_areas: state.plan_bound_work_areas.clone(),
            recent_settled_tool_outcomes: state.recent_settled_tool_outcomes.clone(),
            pending_stage_issue_id: state.pending_stage_issue_id,
            inspected_stage_issue_id: state.inspected_stage_issue_id,
            automatic_discovery: state.automatic_discovery.clone(),
            capability_index: catalog.receipt().capability_index.clone(),
            draft_append_ready: None,
            open_terminal_ready: None,
            open_process_job_ready: None,
            automatic_recommendation_limit: if cfg!(test) { state
                .automatic_discovery
                .as_ref()
                .and_then(|discovery| {
                    discovery.result["semantic_router"]["recommendation_limit"].as_u64()
                })
                .and_then(|limit| usize::try_from(limit).ok())
                .unwrap_or(1) } else { 0 },
            controller_replan_required: state.controller_replan_required,
            owner_monitored: state.owner_monitored,
            checklist_disabled: state.checklist_disabled,
            execution_plan_ready: state.execution_plan_ready,
            goal_availability: state.goal_availability,
            resource_availability: state.resource_availability.clone(),
            observed_worker_results: state.observed_worker_results.clone(),
            finished_worker_receipts: state.finished_worker_receipts.clone(),
            worker_lifecycle_events: state.worker_lifecycle_events.clone(),
        })
    }

    /// Reobserve qualified tool definitions for a new inference request after
    /// a settled session. Pending requests must continue using strict restore.
    /// The historical session remains immutable; only the next surface changes.
    pub fn restore_for_fresh_turn(
        catalog: &CumulativeToolCatalog,
        scope: CumulativeToolSurfaceScope,
        focus: &PlanToolFocus,
        state: &CumulativeModelToolSurfaceState,
    ) -> Result<Self, CumulativeToolSurfaceError> {
        catalog.verify(&CumulativeToolCatalogPolicy::retained_stage5())?;
        if restart_state_is_invalid(state, &scope, &catalog.receipt().capability_index) {
            return Err(CumulativeToolSurfaceError::InvalidRestartState);
        }
        let mut refreshed = state.clone();
        if !cfg!(test) {
            refreshed.automatic_discovery = None;
        }
        let mut changed = false;
        for presented in &mut refreshed.dynamic_catalog.presented_tools {
            let definition = catalog.catalog().tool_definition(
                refreshed.dynamic_catalog.catalog_revision,
                &presented.name,
            ).map_err(|_| CumulativeToolSurfaceError::InvalidRestartState)?;
            let digest = Sha256Digest::hash(&serde_json::to_vec(&definition)
                .map_err(|_| CumulativeToolSurfaceError::InvalidRestartState)?);
            changed |= digest != presented.definition_sha256;
            presented.definition_sha256 = digest;
        }
        if changed {
            refreshed.automatic_discovery = None;
        }
        Self::restore(catalog, scope, focus, &refreshed)
    }

    /// Reconstruct a pending surface after a side-effect-free runtime
    /// preflight recovery. This permits a new exact receipt only when the
    /// complete catalog semantics and immutable runtime profile still match;
    /// the restored model-visible state must differ solely by receipt identity.
    pub fn restore_after_preflight_recovery(
        catalog: &CumulativeToolCatalog,
        scope: CumulativeToolSurfaceScope,
        focus: &PlanToolFocus,
        state: &CumulativeModelToolSurfaceState,
        expected_catalog_semantic_sha256: Sha256Digest,
        expected_runtime_profile_evidence_sha256: Sha256Digest,
    ) -> Result<Self, CumulativeToolSurfaceError> {
        if catalog.semantic_integrity_sha256()? != expected_catalog_semantic_sha256
            || catalog.receipt().runtime_profile_evidence_sha256
                != Some(expected_runtime_profile_evidence_sha256)
        {
            return Err(CumulativeToolSurfaceError::InvalidRestartState);
        }
        let restored = Self::restore(catalog, scope, focus, state)?;
        let mut expected = state.clone();
        expected.catalog_integrity_sha256 = catalog.receipt().integrity_sha256;
        if restored.state() != expected {
            return Err(CumulativeToolSurfaceError::InvalidRestartState);
        }
        Ok(restored)
    }

    #[must_use]
    pub fn state(&self) -> CumulativeModelToolSurfaceState {
        CumulativeModelToolSurfaceState {
            repeated_action: self.repeated_action.clone(),
            requested_tool_schemas: self.requested_tool_schemas.clone(),
            single_tool_slot: self.single_tool_slot.clone(),
            version: self.state_version,
            owner_monitored: self.owner_monitored,
            checklist_disabled: self.checklist_disabled,
            execution_plan_ready: self.execution_plan_ready,
            goal_availability: self.goal_availability,
            resource_availability: self.resource_availability.clone(),
            observed_worker_results: self.observed_worker_results.clone(),
            finished_worker_receipts: self.finished_worker_receipts.clone(),
            worker_lifecycle_events: self.worker_lifecycle_events.clone(),
            scope: self.scope.clone(),
            catalog_integrity_sha256: self.catalog_integrity_sha256,
            dynamic_catalog: self.environment.state(),
            tactical_plan_tool_mode: self.tactical_plan_tool_mode,
            controller_replan_required: self.controller_replan_required,
            post_discovery_tool: self.post_discovery_tool.clone(),
            post_discovery_allows_load: self.post_discovery_allows_load,
            routed_tools: self.routed_tools.clone(),
            routed_work_area: self.routed_work_area,
            routed_action_consumed: self.routed_action_consumed,
            plan_bound_route: self.plan_bound_route,
            plan_bound_work_areas: self.plan_bound_work_areas.clone(),
            recent_settled_tool_outcomes: self.recent_settled_tool_outcomes.clone(),
            pending_stage_issue_id: self.pending_stage_issue_id,
            inspected_stage_issue_id: self.inspected_stage_issue_id,
            automatic_discovery: self.automatic_discovery.clone(),
        }
    }

    /// Retain only controller-settled action evidence. The broker uses a
    /// successful most-recent information action as a small novelty signal;
    /// failed actions remain visible for audit but are not treated as proof
    /// that another tool would have been better.
    pub fn record_settled_tool_outcome(
        &mut self,
        raw_tool: &str,
        passed: bool,
    ) -> Result<(), CumulativeToolSurfaceError> {
        let tool = ToolName::parse(raw_tool)
            .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
        // Controller-only publication actions can settle in the same outer
        // lifecycle, but they are not broker choices and must never enter the
        // model-facing outcome history.
        if controller_owned_model_hidden_action(tool.as_str()) {
            return Ok(());
        }
        if is_controller_tool(tool.as_str())
            || !self.environment.runtime().model_tool_admitted(&tool)
        {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        if let Some(p)=self.requested_tool_schemas.as_mut() {
            if p.automatic_lru && p.slots.iter().any(|s| s.as_ref()==Some(&tool)) {
                p.slot_recency.retain(|n| n!=&tool && p.slots.iter().any(|s| s.as_ref()==Some(n)));
                p.slot_recency.push(tool.clone());
            }
        }
        self.recent_settled_tool_outcomes
            .push(SettledToolOutcome { tool, passed });
        if self.recent_settled_tool_outcomes.len() > MAX_RECENT_SETTLED_TOOL_OUTCOMES {
            let excess = self.recent_settled_tool_outcomes.len() - MAX_RECENT_SETTLED_TOOL_OUTCOMES;
            self.recent_settled_tool_outcomes.drain(..excess);
        }
        if passed {
            self.finish_requested_tool(raw_tool);
        } else {
            // Retain the requested operation so a corrected call can retry it.
            self.automatic_discovery = None;
        }
        Ok(())
    }

    pub fn reobserve(
        &mut self,
        catalog: &CumulativeToolCatalog,
        scope: &CumulativeToolSurfaceScope,
    ) -> Result<Vec<ToolName>, CumulativeToolSurfaceError> {
        if scope != &self.scope {
            return Err(CumulativeToolSurfaceError::ChangedPlanScope);
        }
        catalog.verify(&CumulativeToolCatalogPolicy::retained_stage5())?;
        if self
            .automatic_discovery
            .as_ref()
            .is_some_and(|discovery| discovery.catalog_revision != catalog.catalog().revision())
        {
            self.automatic_discovery = None;
        }
        self.environment.runtime_mut().catalog = catalog.catalog().clone();
        self.catalog_integrity_sha256 = catalog.receipt().integrity_sha256;
        self.capability_index = catalog.receipt().capability_index.clone();
        let changes = self.environment.refresh_catalog();
        if !changes.is_empty() {
            self.automatic_discovery = None;
        }
        if self.post_discovery_tool.as_ref().is_some_and(|pending| {
            !self
                .environment
                .tool_definitions()
                .iter()
                .any(|definition| definition.name == pending.as_str())
        }) {
            self.post_discovery_tool = None;
            self.post_discovery_allows_load = false;
        }
        if self.state_version < REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION
            && !self.environment.has_inactive_presented_tools()
        {
            self.post_discovery_allows_load = false;
        }
        let catalog_revision = self.environment.runtime().catalog.revision();
        if self.routed_tools.iter().any(|name| {
            !self.environment.runtime().model_tool_admitted(name)
                || self
                    .environment
                    .runtime()
                    .catalog
                    .tool_definition(catalog_revision, name)
                    .is_err()
        }) {
            self.clear_routed_route();
        }
        Ok(changes)
    }

    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn selected_tools(&self) -> Vec<ToolName> {
        if self.single_tool_slot.is_some() || self.requested_tool_schemas.is_some() {
            return self.single_selected_tools();
        }
        self.available_tools()
    }

    fn available_tools(&self) -> Vec<ToolName> {
        let mut selected = self.selected_tools_inner();
        if self.controller_replan_required
            && matches!(
                self.tactical_plan_tool_mode,
                TacticalPlanToolMode::Act | TacticalPlanToolMode::Update
            )
        {
            let update = ToolName::parse(PLAN_UPDATE_TOOL).expect("plan.update tool name");
            if !selected.contains(&update) {
                selected.push(update);
            }
        }
        if self.state_version < AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION
            || (!self.owner_monitored
                && matches!(
                    self.tactical_plan_tool_mode,
                    TacticalPlanToolMode::StrategySet
                        | TacticalPlanToolMode::StrategyAdvance
                        | TacticalPlanToolMode::Set
                ))
        {
            return selected;
        }
        // Recommendations are advisory. Every still-loaded qualified action
        // remains callable; discovery controls do not consume an action slot.
        for raw in [if self.direct_name_loading() {CATALOG_LOAD_TOOL} else {CATALOG_SEARCH_TOOL}, CATALOG_AUTO_SEARCH_TOOL] {
            let name = ToolName::parse(raw).expect("fixed tool name");
            if !selected.contains(&name) {
                selected.push(name);
            }
        }
        // Report implementation findings during work without manufacturing an
        // issue from every tool failure. Historical pending surfaces replay
        // their original control ordering unchanged.
        if self.state_version >= IMPLEMENTATION_ISSUE_REPORT_STATE_VERSION {
            let issue = ToolName::parse(STAGE_ISSUE_TOOL).expect("stage issue tool name");
            if !selected.contains(&issue) {
                selected.push(issue);
            }
        }
        // Pending v22 turns must retain their exact schema ordering. Fresh
        // turns expose file.read through the loaded cache below: advertising
        // an evicted read here would add a fifth action and fail admission.
        if self.state_version < CACHE_BOUND_ACTION_SELECTION_STATE_VERSION {
            let read = ToolName::parse(local_ai_tools::FILE_READ_TOOL).expect("fixed read name");
            if !selected.contains(&read) {
                selected.push(read);
            }
        }
        for definition in self.environment.tool_definitions() {
            let name = ToolName::parse(&definition.name).expect("validated tool name");
            if !is_controller_tool(name.as_str())
                && self.environment.runtime().model_tool_admitted(&name)
                && !selected.contains(&name)
            {
                selected.push(name);
            }
        }
        if self.environment.has_inactive_presented_tools() {
            let load = ToolName::parse(CATALOG_LOAD_TOOL).expect("fixed load name");
            if !selected.contains(&load) {
                selected.push(load);
            }
        }
        if self.owner_monitored {
            if crate::communication::enabled() {
                selected.push(ToolName::parse(crate::communication::TOOL).expect("communication control"));
            }
            if crate::cumulative_research_notes::enabled() {
                selected.push(ToolName::parse(crate::cumulative_research_notes::TOOL).expect("notes control name"));
            }
            if crate::cumulative_skills::enabled() {
                selected.push(ToolName::parse(crate::cumulative_skills::TOOL).expect("skill control name"));
            }
            if self.state_version >= GOAL_CONTROL_STATE_VERSION
                && crate::cumulative_goal_control::desktop_goal_authorization() != Some(false)
            {
                for name in crate::cumulative_goal_control::GOAL_TOOLS {
                    if name == "goal.create"
                        && crate::cumulative_goal_control::desktop_goal_authorization().is_some()
                    {
                        continue;
                    }
                    selected.push(ToolName::parse(name).expect("goal control name"));
                }
            }
            if self.state_version >= SPLIT_CONTEXT_PROBLEMS_STATE_VERSION {
                selected.retain(|name| !is_stage_issue_tool(name.as_str()));
                selected.push(ToolName::parse(PROBLEMS_TOOL).expect("problem tool name"));
            }
            if self.uses_checklist() && !selected.iter().any(|name| name.as_str() == CHECKLIST_TOOL)
            {
                selected.push(ToolName::parse(CHECKLIST_TOOL).expect("checklist tool name"));
            }
            for definition in tactical_plan_control_definitions() {
                if self.uses_checklist()
                    && matches!(
                        definition.name.as_str(),
                        STRATEGY_SET_TOOL | STRATEGY_ADVANCE_TOOL
                    )
                {
                    continue;
                }
                let name = ToolName::parse(definition.name).expect("valid plan control name");
                if !selected.contains(&name) {
                    selected.push(name);
                }
            }
        }
        if self.checklist_disabled {
            selected.retain(|name| name.as_str() != CHECKLIST_TOOL);
        }
        if self.owner_monitored && self.execution_plan_ready == Some(false) {
            selected.retain(|name| name.as_str() != PLAN_UPDATE_TOOL);
        }
        if self.automatic_recommendation_limit == 0 {
            selected.retain(|name| name.as_str() != CATALOG_AUTO_SEARCH_TOOL);
        }
        if self.direct_name_loading() { selected.retain(|name|name.as_str()!=CATALOG_SEARCH_TOOL); }
        if self.auto_execute_on_load() && !self.optional_schema_loading() { selected.retain(|name| name.as_str() != CATALOG_LOAD_TOOL); }
        selected.retain(|name| self.resource_applicable(name));
        selected
    }

    #[allow(clippy::too_many_lines)]
    fn selected_tools_inner(&self) -> Vec<ToolName> {
        // A fresh current-interface session must establish its durable plan
        // before any work selection or action schema is visible.  Hiding the
        // other tools, rather than merely instructing the model not to call
        // them, makes the state transition unambiguous and prevents work from
        // racing ahead of the retained plan.  Historical pending turns keep
        // their exact earlier schema through their retained state version.
        if !self.owner_monitored
            && self.state_version >= HIERARCHICAL_PLAN_STATE_VERSION
            && matches!(
                self.tactical_plan_tool_mode,
                TacticalPlanToolMode::StrategySet
                    | TacticalPlanToolMode::StrategyAdvance
                    | TacticalPlanToolMode::Set
            )
        {
            let tool = match self.tactical_plan_tool_mode {
                TacticalPlanToolMode::StrategySet => STRATEGY_SET_TOOL,
                TacticalPlanToolMode::StrategyAdvance => STRATEGY_ADVANCE_TOOL,
                TacticalPlanToolMode::Set => PLAN_SET_TOOL,
                _ => unreachable!("planning mode was checked"),
            };
            return self
                .with_stage_issue_tool(vec![ToolName::parse(tool).expect("planning tool name")]);
        }
        if self.state_version == ADAPTIVE_TOOL_BROKER_STATE_VERSION
            && !self.plan_bound_work_areas.is_empty()
        {
            let mut selected =
                vec![ToolName::parse(WORK_SELECT_TOOL).expect("work.select tool name")];
            if self.tactical_plan_tool_mode == TacticalPlanToolMode::Update {
                selected.push(ToolName::parse(PLAN_UPDATE_TOOL).expect("plan.update tool name"));
            }
            return self.with_stage_issue_tool(selected);
        }
        if !self.routed_tools.is_empty() {
            let mut selected = self.routed_tools.clone();
            // A plan-derived route remains advisory. Historical states return
            // to work.select; fresh model-directed states expose catalog.search
            // so the model states the needed operation in ordinary language.
            if self.route_allows_reselection() {
                selected.push(
                    ToolName::parse(
                        if self.state_version >= MODEL_DIRECTED_DISCOVERY_STATE_VERSION {
                            CATALOG_SEARCH_TOOL
                        } else {
                            WORK_SELECT_TOOL
                        },
                    )
                    .expect("discovery control tool name"),
                );
            }
            if self.tactical_plan_tool_mode == TacticalPlanToolMode::Set {
                selected.push(ToolName::parse(PLAN_SET_TOOL).expect("plan.set tool name"));
            } else if (self.plan_bound_route
                || self.leased_route_is_active() && self.routed_action_consumed)
                && self.tactical_plan_tool_mode == TacticalPlanToolMode::Update
            {
                selected.push(ToolName::parse(PLAN_UPDATE_TOOL).expect("plan.update tool name"));
            }
            return self.with_stage_issue_tool(selected);
        }
        if let Some(pending) = &self.post_discovery_tool {
            let mut selected = vec![pending.clone()];
            if self.post_discovery_allows_load {
                selected.push(
                    ToolName::parse(
                        if self.state_version >= REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION {
                            CATALOG_SEARCH_TOOL
                        } else {
                            CATALOG_LOAD_TOOL
                        },
                    )
                    .expect("alternate discovery tool name"),
                );
            }
            // Discovery may finish before the required initial plan exists.
            // Keep the discovered action ready, but never hide the only
            // controller action that can unlock it.
            if self.state_version >= COMPACT_WORK_INTERFACE_STATE_VERSION
                && self.tactical_plan_tool_mode == TacticalPlanToolMode::Set
            {
                selected.push(ToolName::parse(PLAN_SET_TOOL).expect("plan.set tool name"));
            }
            return self.with_stage_issue_tool(selected);
        }
        let mut selected = self
            .environment
            .tool_definitions()
            .iter()
            // catalog.load is meaningful only after a search returned exact
            // deferred names. Presenting it before that handoff asks the model
            // to reconstruct controller catalog state it cannot know.
            .filter(|definition| {
                (if self.state_version >= MODEL_DIRECTED_DISCOVERY_STATE_VERSION {
                    !matches!(
                        definition.name.as_str(),
                        CATALOG_LOAD_TOOL | CATALOG_REQUEST_TOOL
                    )
                } else {
                    self.state_version < COMPACT_WORK_INTERFACE_STATE_VERSION
                        || !matches!(
                            definition.name.as_str(),
                            CATALOG_SEARCH_TOOL | CATALOG_LOAD_TOOL | CATALOG_REQUEST_TOOL
                        )
                }) && (self.draft_append_ready != Some(false)
                    || !draft_tool_requires_open_draft(&definition.name))
                    && self.environment.runtime().model_tool_admitted(
                        &ToolName::parse(&definition.name)
                            .expect("validated model tool definition"),
                    )
            })
            .map(|definition| ToolName::parse(&definition.name).expect("validated tool name"))
            .collect::<Vec<_>>();
        if self.state_version >= MODEL_DIRECTED_DISCOVERY_STATE_VERSION {
            let search = ToolName::parse(CATALOG_SEARCH_TOOL).expect("catalog.search tool name");
            if !selected.contains(&search) {
                selected.push(search);
            }
        } else if self.state_version >= COMPACT_WORK_INTERFACE_STATE_VERSION {
            selected.push(ToolName::parse(WORK_SELECT_TOOL).expect("work.select tool name"));
        }
        selected.extend(
            tactical_plan_control_definitions()
                .into_iter()
                .filter(|definition| {
                    (self.owner_monitored
                        && !(self.uses_checklist()
                            && matches!(
                                definition.name.as_str(),
                                STRATEGY_SET_TOOL | STRATEGY_ADVANCE_TOOL
                            )))
                        || (!self.owner_monitored
                            && match self.tactical_plan_tool_mode {
                                // Historical version-one states predate strategy.set and
                                // must replay their exact plan.set/plan.update/plan.read
                                // surface without gaining a newly introduced schema.
                                TacticalPlanToolMode::LegacyBoth => !matches!(
                                    definition.name.as_str(),
                                    STRATEGY_SET_TOOL | STRATEGY_ADVANCE_TOOL
                                ),
                                TacticalPlanToolMode::StrategySet => {
                                    definition.name == STRATEGY_SET_TOOL
                                }
                                TacticalPlanToolMode::StrategyAdvance => {
                                    definition.name == STRATEGY_ADVANCE_TOOL
                                }
                                TacticalPlanToolMode::Set => definition.name == PLAN_SET_TOOL,
                                TacticalPlanToolMode::Act => false,
                                // The exact plan and handoff are supplied in every fresh
                                // work capsule. A model-facing plan.read duplicates that
                                // state and was a recurrent no-progress loop. Keep the
                                // executable read route for historical replay, but expose
                                // only the meaningful mutation on current turns.
                                TacticalPlanToolMode::Update => {
                                    if self.state_version < COMPACT_WORK_INTERFACE_STATE_VERSION {
                                        definition.name != PLAN_SET_TOOL
                                    } else {
                                        definition.name == PLAN_UPDATE_TOOL
                                    }
                                }
                            })
                })
                .map(|definition| {
                    ToolName::parse(definition.name).expect("validated tactical plan tool name")
                }),
        );
        self.with_stage_issue_tool(selected)
    }

    fn with_stage_issue_tool(&self, mut selected: Vec<ToolName>) -> Vec<ToolName> {
        if let Some(pending) = self.pending_stage_issue_id {
            let issue = ToolName::parse(if self.inspected_stage_issue_id == Some(pending) {
                STAGE_ISSUE_UPDATE_TOOL
            } else {
                STAGE_ISSUE_TOOL
            })
            .expect("stage issue tool name");
            if !selected.contains(&issue) {
                selected.push(issue);
            }
        }
        selected
    }

    /// Bind one exact recorded issue without exposing its body. Rebinding the
    /// same issue is idempotent. A newer failure replaces the presentation
    /// binding while every older unresolved issue remains durable and cold.
    pub fn bind_stage_issue(
        &mut self,
        issue_id: StageIssueId,
    ) -> Result<(), CumulativeToolSurfaceError> {
        if !issue_id.is_v7() {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        if self.pending_stage_issue_id != Some(issue_id) {
            self.inspected_stage_issue_id = None;
            self.pending_stage_issue_id = Some(issue_id);
        }
        Ok(())
    }

    #[must_use]
    pub const fn pending_stage_issue_id(&self) -> Option<StageIssueId> {
        self.pending_stage_issue_id
    }

    /// Advance the model-facing issue control only after the authoritative
    /// body was returned successfully. This is a settled controller state
    /// transition, so an old restored surface may safely adopt the current
    /// state version before the next model turn.
    pub fn mark_stage_issue_inspected(
        &mut self,
        issue_id: StageIssueId,
    ) -> Result<(), CumulativeToolSurfaceError> {
        if self.pending_stage_issue_id != Some(issue_id) || !issue_id.is_v7() {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        if !self.uses_numbered_arguments() && !self.uses_readable_arguments() {
            self.state_version = CUMULATIVE_TOOL_SURFACE_STATE_VERSION;
        }
        self.inspected_stage_issue_id = Some(issue_id);
        Ok(())
    }

    pub fn clear_stage_issue(&mut self, issue_id: StageIssueId) {
        if self.pending_stage_issue_id == Some(issue_id) {
            self.pending_stage_issue_id = None;
            self.inspected_stage_issue_id = None;
        }
    }

    fn route_allows_reselection(&self) -> bool {
        if self.state_version >= LEASED_INFORMATION_ROUTE_STATE_VERSION
            && self.leased_route_is_active()
        {
            self.routed_action_consumed
        } else if self.state_version >= ONE_TURN_ACTION_ROUTE_STATE_VERSION {
            self.plan_bound_route && self.state_version >= HIERARCHICAL_PLAN_STATE_VERSION
        } else {
            self.state_version >= REVISABLE_ACTION_ROUTE_STATE_VERSION
                || self.plan_bound_route && self.state_version >= HIERARCHICAL_PLAN_STATE_VERSION
        }
    }

    fn leased_route_is_active(&self) -> bool {
        self.state_version >= LEASED_INFORMATION_ROUTE_STATE_VERSION
            && !self.plan_bound_route
            && self
                .routed_work_area
                .is_some_and(ModelWorkArea::leases_across_actions)
    }

    fn clear_routed_route(&mut self) {
        self.routed_tools.clear();
        self.routed_work_area = None;
        self.routed_action_consumed = false;
        self.plan_bound_route = false;
        self.plan_bound_work_areas.clear();
    }

    /// Bind whether `draft.append` has an authoritative open-draft target for
    /// this fresh turn. Work routing must never advertise append without the
    /// draft id/version/offset that make it executable.
    pub fn bind_draft_append_ready(&mut self, ready: bool) -> Result<(), CumulativeToolSurfaceError> {
        self.draft_append_ready = Some(ready);
        self.environment.runtime_mut().draft_append_ready = Some(ready);
        // A fresh authoritative draft-state observation changes which loaded
        // continuation schemas are applicable. Rebuild presentation so an
        // unavailable append cannot be rediscovered or loaded.
        let _ = self.environment.refresh_catalog();
        if ready && self.requested_tool_schemas.as_ref().is_some_and(|p|!p.retain_until_replaced) {
            self.focus_requested_tool(&ToolName::parse("file.write")
                .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?)?;
        }
        if self.requested_tool_schemas.is_some() {
            let callable = self.selected_tools();
            if self.automatic_discovery.as_ref().is_some_and(|discovery| {
                ["activated_tools", "already_active_tools"].iter().any(|field| {
                    discovery.result[*field].as_array().into_iter().flatten()
                        .filter_map(Value::as_str)
                        .any(|name| !callable.iter().any(|tool| tool.as_str() == name))
                })
            }) {
                self.automatic_discovery = None;
            }
        }
        Ok(())
    }

    /// Writer receipts carry the post-action open operations, even when only
    /// one chunk was accepted. This observation precedes schema settlement.
    pub fn synchronize_write_operation(
        &mut self,
        tool: &str,
        output: &Value,
    ) -> Result<(), CumulativeToolSurfaceError> {
        if tool == "file.write"
            && let Some(open) = output.get("open_writes").and_then(Value::as_array)
        {
            self.bind_draft_append_ready(!open.is_empty())?;
        }
        Ok(())
    }

    pub fn synchronize_worker_operation(&mut self, tool: &str, output: &Value) {
        if !local_ai_tools::process::names::is_tool(tool) { return; }
        let Some(workers)=output.get("workers").and_then(Value::as_array) else{return};
        if let Some(resources)=self.resource_availability.as_mut() {
            let live=workers.iter().filter(|w|matches!(w["state"].as_str(),Some("running"|"prepared"|"cancellation_requested"|"unknown")))
                .filter_map(|w|w["id"].as_str().map(str::to_owned)).collect();
            resources.allowed_targets.entry(tool.into()).or_default().insert("cancel".into(),live);
        }
    }

    pub fn resource_applicable(&self, name: &ToolName) -> bool {
        self.goal_availability.is_none_or(|state| state.allows(name.as_str()))
            && self.resource_availability.as_ref().is_none_or(|state| state.allows(name.as_str()))
    }

    pub fn bind_goal_availability(&mut self, state: Option<crate::cumulative_goal_control::GoalState>) {
        let observed = Some(crate::cumulative_goal_control::GoalToolAvailability { state });
        if self.goal_availability != observed { self.automatic_discovery = None; }
        self.goal_availability = observed;
    }

    pub fn bind_resource_availability(&mut self, mut state: local_ai_core::tool_owned_state::ToolResourceAvailability) {
        if self.owner_monitored && crate::cumulative_planning_lock::enabled() { state.planning_tools_locked = true; }
        if self.resource_availability.as_ref() != Some(&state) { self.automatic_discovery = None; }
        let ended = [local_ai_tools::process::names::TERMINAL,local_ai_tools::process::names::JOB].into_iter().filter(|name| {
            let live=|r:&local_ai_core::tool_owned_state::ToolResourceAvailability|r.allowed_targets.get(*name).and_then(|f|f.get("cancel")).is_some_and(|ids|!ids.is_empty());
            self.resource_availability.as_ref().is_some_and(live) && !live(&state)
        }).collect::<Vec<_>>();
        self.environment.runtime_mut().unavailable_resources = state.unavailable_tools.keys().cloned().collect();
        self.environment.deactivate_model_inadmissible_tools();
        if let Some(requested) = self.requested_tool_schemas.as_mut() {
            if !state.allows("browser.action") {
                requested.browser_session = false;
            }
            // A worker exiting changes its resource IDs, not the availability
            // of the combined start/use API. Retained schemas expire only on
            // replacement or actual tool unavailability.
            // Additive help has a compaction lifetime, independent of a live
            // resource. Hide an unavailable action now, but retain its requested
            // definition so a replacement browser/session can use it again.
            // The selection and proposal paths still check current prerequisites.
            requested.active.retain(|name| requested.permanent_guidance || state.allows(name.as_str())
                && (requested.retain_until_replaced || !ended.contains(&name.as_str())));
            requested.automatic.retain(|name| requested.active.contains(name));
            for slot in &mut requested.slots {if slot.as_ref().is_some_and(|name|!requested.active.contains(name)){*slot=None;}}
        }
        self.routed_tools.retain(|name| state.allows(name.as_str()));
        if self.routed_tools.is_empty() && self.routed_work_area.is_some() { self.clear_routed_route(); }
        if self.post_discovery_tool.as_ref().is_some_and(|name| !state.allows(name.as_str())) {
            self.post_discovery_tool = None;
            self.post_discovery_allows_load = false;
        }
        self.resource_availability = Some(state);
    }

    pub fn resource_availability(&self) -> Option<&local_ai_core::tool_owned_state::ToolResourceAvailability> {
        self.resource_availability.as_ref()
    }

    pub fn known_worker_handles(&self) -> Vec<String> {
        let mut handles = Vec::new();
        if let Some(resources) = &self.resource_availability {
            for (tool, field, prefix) in [("terminal.session.observe", "terminal_session_id", "terminal:"), ("process.job.status", "job_id", "job:")] {
                if let Some(ids) = resources.allowed_targets.get(tool).and_then(|fields| fields.get(field)) {
                    handles.extend(ids.iter().map(|id| format!("{prefix}{id}")));
                }
            }
        }
        handles
    }

    pub fn finished_worker_receipts(&self) -> &BTreeMap<String, Sha256Digest> {
        &self.finished_worker_receipts
    }

    pub fn remember_finished_worker_receipt(&mut self, handle: String, receipt: Sha256Digest) {
        self.finished_worker_receipts.insert(handle, receipt);
    }

    pub fn record_worker_lifecycle(&mut self, event: Value) {
        if !self.worker_lifecycle_events.iter().any(|prior| prior["event_id"] == event["event_id"]) {
            self.worker_lifecycle_events.push(event);
        }
    }

    pub fn worker_lifecycle_events(&self) -> &[Value] { &self.worker_lifecycle_events }

    pub fn first_worker_result_delivery(&mut self, identity: String) -> bool {
        self.observed_worker_results.insert(identity)
    }

    pub fn bind_open_external_handles(&mut self, handles: &[String]) {
        let terminals = handles.iter().any(|handle| handle.starts_with("terminal:"));
        let jobs = handles.iter().any(|handle| handle.starts_with("job:"));
        if self.open_terminal_ready.is_some_and(|old| old != terminals)
            || self.open_process_job_ready.is_some_and(|old| old != jobs)
        {
            self.automatic_discovery = None;
        }
        self.open_terminal_ready = Some(terminals);
        self.open_process_job_ready = Some(jobs);
        if self.automatic_discovery.as_ref().is_some_and(|discovery| {
            discovery.result["activated_tools"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(
                    discovery.result["already_active_tools"]
                        .as_array()
                        .into_iter()
                        .flatten(),
                )
                .any(|name| {
                    name.as_str()
                        .and_then(|name| ToolName::parse(name).ok())
                        .is_some_and(|name| !self.automatic_recommendation_ready(&name))
                })
        }) {
            self.automatic_discovery = None;
        }
    }

    #[cfg(test)]
    pub fn bind_automatic_recommendation_limit(
        &mut self,
        limit: usize,
    ) -> Result<(), CumulativeToolSurfaceError> {
        if !matches!(limit, 0 | 1 | 3 | 4 | 5) {
            return Err(CumulativeToolSurfaceError::InvalidRecommendationLimit);
        }
        if self.automatic_recommendation_limit != limit {
            self.automatic_discovery = None;
        }
        self.automatic_recommendation_limit = limit;
        Ok(())
    }

    /// Older snapshots did not store a disabled recommendation limit. The
    /// authenticated pending selection proves whether that control was hidden.
    /// This restores presentation only; it cannot enable an absent operation.
    pub fn restore_pending_recommendation_visibility(&mut self, selected: &[ToolName]) {
        if !selected.iter().any(|name| name.as_str() == CATALOG_AUTO_SEARCH_TOOL) {
            self.automatic_recommendation_limit = 0;
        }
    }

    pub fn automatic_recommendation_ready(&self, name: &ToolName) -> bool {
        if self.resource_availability.is_some() { return self.resource_applicable(name); }
        !(self.open_terminal_ready == Some(false)
            && name.as_str().starts_with("terminal.session.")
            && name.as_str() != "terminal.session.start"
            || self.open_process_job_ready == Some(false)
                && name.as_str().starts_with("process.job.")
                && name.as_str() != "process.job.start")
    }

    /// A controller route has narrowed the next turn to concrete action
    /// schemas or to a compact model-directed work-area search. Callers use
    /// this boundary to apply execution-specific generation controls without
    /// reducing planning or diagnosis quality.
    #[must_use]
    pub const fn has_controller_action_route(&self) -> bool {
        !self.routed_tools.is_empty()
            || self.post_discovery_tool.is_some()
            || !self.plan_bound_work_areas.is_empty()
    }

    /// Advisory recommendations classify generation effort without restricting actions.
    pub fn has_automatic_reasoning_route(&self) -> bool {
        self.automatic_discovery.as_ref().is_some_and(|discovery| {
            discovery.catalog_revision == self.environment.runtime().catalog.revision()
                && discovery.result["status"] == "passed"
        }) && self.reasoning_focus_tools().iter().any(|name| {
            !is_controller_tool(name.as_str()) && self.automatic_recommendation_ready(name)
        })
    }

    /// A controller result promised this exact route, or an information route
    /// remains leased after its first action. Automatic defaults (including
    /// open-draft and plan routes) must not replace either state.
    #[must_use]
    pub const fn has_pending_or_leased_action_route(&self) -> bool {
        self.post_discovery_tool.is_some()
            || !self.routed_tools.is_empty() && !self.plan_bound_route
    }

    /// Once the model has published its tactical plan, every fresh turn is an
    /// execution turn even while the compact router is between exact action
    /// routes. Keeping that boundary explicit prevents a max-thinking model
    /// from drafting an entire file in private reasoning before it calls
    /// `work.select` for the already-retained next action.
    #[must_use]
    pub const fn tactical_plan_is_executing(&self) -> bool {
        matches!(
            self.tactical_plan_tool_mode,
            TacticalPlanToolMode::Act | TacticalPlanToolMode::Update
        )
    }

    /// Generation effort follows the current intent, not every callable cached
    /// schema. This is advisory metadata; it never narrows tool admission.
    pub const fn uses_checklist(&self) -> bool {
        self.owner_monitored
            && self.state_version >= CHECKLIST_STATE_VERSION
            && !self.checklist_disabled
    }

    pub const fn bind_checklist_enabled(&mut self, enabled: bool) {
        self.checklist_disabled = !enabled;
    }

    pub fn reasoning_focus_tools(&self) -> Vec<ToolName> {
        let planning = match self.tactical_plan_tool_mode {
            TacticalPlanToolMode::StrategySet => Some(STRATEGY_SET_TOOL),
            TacticalPlanToolMode::StrategyAdvance => Some(STRATEGY_ADVANCE_TOOL),
            TacticalPlanToolMode::Set => Some(PLAN_SET_TOOL),
            _ if self.controller_replan_required => Some(PLAN_UPDATE_TOOL),
            _ => None,
        };
        if let Some(name) = planning.filter(|_| !self.owner_monitored) {
            return vec![ToolName::parse(name).expect("planning tool name")];
        }
        if let Some(pending) = &self.post_discovery_tool {
            return vec![pending.clone()];
        }
        if !self.routed_tools.is_empty() {
            return self.routed_tools.clone();
        }
        let available = self.selected_tools();
        if let Some(discovery) = &self.automatic_discovery
            && discovery.catalog_revision == self.environment.runtime().catalog.revision()
            && discovery.result["status"] == "passed"
        {
            // A ranked list supplies options, not the model's selected action.
            // Include every active recommendation when classifying generation
            // effort; a leading read must not downshift an available code write.
            let recommended = discovery.result["semantic_router"]["selected_tools"]
                .as_array()
                .or_else(|| discovery.result["activated_tools"].as_array())
                .or_else(|| discovery.result["already_active_tools"].as_array());
            let mut focus = Vec::new();
            for value in recommended.into_iter().flatten() {
                if let Some(name) = value.as_str()
                    && let Ok(name) = ToolName::parse(name)
                    && available.contains(&name)
                    && !focus.contains(&name)
                {
                    focus.push(name);
                }
            }
            if !focus.is_empty() {
                return focus;
            }
        }
        available
            .into_iter()
            .filter(|name| {
                let capability = self.capability_index.get(name);
                self.plan_bound_work_areas
                    .iter()
                    .any(|area| model_work_area_accepts(*area, capability))
            })
            .collect()
    }

    /// Replace an attempted one-shot discovery handoff with one exact recovery
    /// schema. This is used only when the model reached its output limit before
    /// the discovered call could be parsed or proposed, so retaining the
    /// unusable schema would force the same failed route on the next turn.
    pub fn redirect_incomplete_post_discovery_tool(
        &mut self,
        attempted: &str,
        recovery: &str,
    ) -> Result<bool, CumulativeToolSurfaceError> {
        let expected = self
            .post_discovery_tool
            .as_ref()
            .is_some_and(|pending| pending.as_str() == attempted)
            || self
                .routed_tools
                .iter()
                .any(|pending| pending.as_str() == attempted);
        if !expected || is_controller_tool(recovery) {
            return Ok(false);
        }
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.clear_routed_route();
        self.focus_exact_tool(recovery)?;
        Ok(true)
    }

    /// Controller-select one exact already-qualified action schema for the
    /// next fresh model turn. Unlike model-authored discovery, this is used
    /// only when retained runtime state proves the sole safe continuation
    /// (for example, an empty open draft must receive `draft.append`, not a
    /// second `draft.begin`). It changes presentation only and grants no
    /// execution authority.
    pub fn focus_exact_tool(
        &mut self,
        name: &str,
    ) -> Result<(), CumulativeToolSurfaceError> {
        if is_controller_tool(name) {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        let name = ToolName::parse(name)
            .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
        if self.requested_tool_schemas.is_some() {
            return self.focus_requested_tool(&name);
        }
        if self.post_discovery_tool.as_ref() == Some(&name)
            && self.selected_tools_inner() == self.focused_tool_selection(&name)
        {
            return Ok(());
        }
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.clear_routed_route();
        let call = ToolCallProposal {
            call_id: MessageId::new(),
            name: CATALOG_LOAD_TOOL.into(),
            arguments: json!({
                "catalog_revision": self.environment.runtime().catalog.revision(),
                "name": name,
            }),
        };
        let CumulativeToolProposalDisposition::ControllerResult { result } = self.propose(&call)?
        else {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        };
        let expected_selection = self.focused_tool_selection(&name);
        if result["status"] != "passed"
            || self.post_discovery_tool.as_ref() != Some(&name)
            || self.selected_tools_inner() != expected_selection
        {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        Ok(())
    }

    /// Recommend one exact recovery action while preserving model-directed
    /// search. This is for recoverable state mismatches where the suggested
    /// tool remains correct for the failed target, but the model may truthfully
    /// decide that target needs no mutation and continue with a different
    /// operation (for example, create the next missing file). The recommendation
    /// remains one schema; search replaces it and executes nothing.
    pub fn focus_recoverable_tool(
        &mut self,
        name: &str,
    ) -> Result<(), CumulativeToolSurfaceError> {
        self.focus_exact_tool(name)?;
        if self.requested_tool_schemas.is_some() {
            return Ok(());
        }
        if self.state_version < REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION
            || self.post_discovery_tool.is_none()
            || !self.routed_tools.is_empty()
        {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        self.post_discovery_allows_load = true;
        Ok(())
    }

    /// Activate a retained plan route. Current area routes expose only the
    /// compact model-directed broker; historical exact routes keep their
    /// original one-or-two-tool behavior. This changes presentation only.
    pub fn focus_planned_tools(
        &mut self,
        names: &[String],
    ) -> Result<(), CumulativeToolSurfaceError> {
        if names.is_empty() || names.len() > 2 {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        let areas = names
            .iter()
            .map(|name| model_work_area_from_tag(name))
            .collect::<Option<Vec<_>>>();
        if let Some(areas) = areas
            && self.state_version >= ADAPTIVE_TOOL_BROKER_STATE_VERSION
        {
            let mut deduplicated = Vec::with_capacity(areas.len());
            for area in areas {
                if !deduplicated.contains(&area) {
                    deduplicated.push(area);
                }
            }
            self.post_discovery_tool = None;
            self.post_discovery_allows_load = false;
            self.routed_tools.clear();
            self.routed_work_area = None;
            self.routed_action_consumed = false;
            self.plan_bound_route = true;
            self.plan_bound_work_areas = deduplicated;
            return Ok(());
        }
        let catalog_revision = self.environment.runtime().catalog.revision();
        let mut selected = Vec::with_capacity(names.len());
        for raw in names {
            let effective = if self.environment.runtime().unified_writer && legacy_writer_name(raw)
            {
                local_ai_tools::FILE_WRITE_TOOL
            } else if self.draft_append_ready == Some(true) && raw == DRAFT_BEGIN_TOOL {
                DRAFT_APPEND_TOOL
            } else if self.draft_append_ready == Some(false) && draft_tool_requires_open_draft(raw)
            {
                DRAFT_BEGIN_TOOL
            } else {
                raw.as_str()
            };
            if is_controller_tool(effective) {
                return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
            }
            let name = ToolName::parse(effective)
                .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
            if !self.environment.runtime().model_tool_admitted(&name)
                || self
                    .environment
                    .runtime()
                    .catalog
                    .tool_definition(catalog_revision, &name)
                    .is_err()
            {
                return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
            }
            if !selected.contains(&name) {
                selected.push(name);
            }
        }
        if self.state_version >= CACHE_BOUND_ACTION_SELECTION_STATE_VERSION {
            // Exact advisory routes share the same bounded action cache as
            // discovery. Adding an open-draft schema beside a full cache
            // would otherwise exceed fresh-turn admission before inference.
            for tool in &selected {
                let loaded = self.environment.execute(
                    &ToolCallProposal {
                        call_id: MessageId::new(),
                        name: CATALOG_LOAD_TOOL.into(),
                        arguments: json!({"name": tool}),
                    },
                    &mut || false,
                )?;
                if loaded["status"] != "passed" {
                    return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
                }
            }
            let definitions = self.environment.tool_definitions();
            if selected.iter().any(|tool| {
                !definitions
                    .iter()
                    .any(|definition| definition.name == tool.as_str())
            }) {
                return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
            }
        }
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.routed_tools = selected;
        self.routed_work_area = None;
        self.routed_action_consumed = false;
        self.plan_bound_route = true;
        self.plan_bound_work_areas.clear();
        Ok(())
    }

    pub fn clear_planned_route(&mut self) {
        if self.plan_bound_route {
            self.clear_routed_route();
        }
    }

    /// Discard a stale exact or leased work route after a rejected plan
    /// transition. The authoritative active-step route is rebound from the
    /// durable plan before the next inference turn.
    pub fn clear_action_route_for_plan_recovery(&mut self) {
        self.automatic_discovery = None;
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.clear_routed_route();
    }

    /// Reconcile the presentation-only work route with a settled controller
    /// plan result. A failed update leaves the durable plan unchanged, but a
    /// temporary lease may still describe obsolete work and must be dropped.
    pub fn reconcile_tactical_plan_result(&mut self, tool: &str, status: Option<&str>) {
        if matches!(
            tool,
            STRATEGY_SET_TOOL | STRATEGY_ADVANCE_TOOL | PLAN_SET_TOOL | PLAN_UPDATE_TOOL
        ) && status == Some("settled")
        {
            self.clear_planned_route();
        } else if tool == PLAN_UPDATE_TOOL && status == Some("failed") {
            self.clear_action_route_for_plan_recovery();
        }
    }

    fn focused_tool_selection(&self, name: &ToolName) -> Vec<ToolName> {
        let mut selected = vec![name.clone()];
        if self.state_version >= COMPACT_WORK_INTERFACE_STATE_VERSION
            && self.tactical_plan_tool_mode == TacticalPlanToolMode::Set
        {
            selected.push(ToolName::parse(PLAN_SET_TOOL).expect("plan.set tool name"));
        }
        self.with_stage_issue_tool(selected)
    }

    /// Select only state-applicable compact-plan controls. A successful plan
    /// set or update already returns the exact plan and handoff, so the next
    /// turn must perform work. Once a real action settles, update/read become
    /// useful again. This state is derived from the durable plan head on every
    /// production open, not trusted from caller-controlled restart state.
    #[allow(clippy::fn_params_excessive_bools)]
    pub fn synchronize_tactical_plan(
        &mut self,
        strategy_initialized: bool,
        initialized: bool,
        strategy_advance_required: bool,
        plan_action_required: bool,
    ) {
        if self.execution_plan_ready != Some(initialized) {
            self.automatic_discovery = None;
        }
        self.execution_plan_ready = Some(initialized);
        self.tactical_plan_tool_mode =
            if !strategy_initialized && self.state_version >= HIERARCHICAL_PLAN_STATE_VERSION {
                TacticalPlanToolMode::StrategySet
            } else if strategy_advance_required {
                TacticalPlanToolMode::StrategyAdvance
            } else if !initialized {
                TacticalPlanToolMode::Set
            } else if plan_action_required {
                TacticalPlanToolMode::Act
            } else {
                TacticalPlanToolMode::Update
            };
    }

    pub const fn bind_controller_replan_required(&mut self, required: bool) {
        self.controller_replan_required = required;
    }

    pub fn bind_owner_monitoring(&mut self, enabled: bool) {
        self.owner_monitored = enabled;
        self.environment.runtime_mut().unified_tool_interface =
            enabled && self.state_version >= UNIFIED_TOOL_INTERFACE_STATE_VERSION;
        if enabled {
            self.controller_replan_required = false;
        }
    }

    /// Upgrade only a fresh turn. A retained pending turn keeps its historical
    /// selected-tool surface byte-for-byte so restart replay remains exact.
    pub fn upgrade_model_interface(&mut self) {
        let pending_model_action = self
            .post_discovery_tool
            .as_ref()
            .is_some_and(|name| !controller_owned_model_hidden_action(name.as_str()))
            || !self.routed_tools.is_empty()
                && self
                    .routed_tools
                    .iter()
                    .all(|name| !controller_owned_model_hidden_action(name.as_str()));
        if pending_model_action && self.state_version < AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION
        {
            return;
        }
        self.state_version = if self.uses_readable_arguments()
            || self.owner_monitored && local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_ARGUMENT_STYLE").as_deref() == Ok("readable") {
            READABLE_ARGUMENT_STATE_VERSION
        } else if self.uses_numbered_arguments()
            || self.owner_monitored && local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_ARGUMENT_STYLE").as_deref() == Ok("numbered") {
            NUMBERED_ARGUMENT_STATE_VERSION
        } else { CUMULATIVE_TOOL_SURFACE_STATE_VERSION };
        self.environment
            .runtime_mut()
            .allow_controller_owned_actions = false;
        self.environment.runtime_mut().unified_tool_interface = self.owner_monitored;
        self.environment.deactivate_model_inadmissible_tools();
        if self
            .post_discovery_tool
            .as_ref()
            .is_some_and(|name| controller_owned_model_hidden_action(name.as_str()))
        {
            self.post_discovery_tool = None;
            self.post_discovery_allows_load = false;
        }
        if self
            .routed_tools
            .iter()
            .any(|name| controller_owned_model_hidden_action(name.as_str()))
        {
            self.clear_routed_route();
        }
    }

    #[must_use]
    pub fn uses_numbered_arguments(&self) -> bool {
        self.owner_monitored && self.state_version == NUMBERED_ARGUMENT_STATE_VERSION
    }

    #[must_use]
    pub fn uses_readable_arguments(&self) -> bool {
        self.owner_monitored && self.state_version == READABLE_ARGUMENT_STATE_VERSION
    }

    #[must_use]
    pub fn uses_tool_interface_v2(&self) -> bool {
        self.owner_monitored && self.state_version >= UNIFIED_TOOL_INTERFACE_STATE_VERSION
            && !self.uses_numbered_arguments() && !self.uses_readable_arguments()
    }

    #[must_use]
    /// Previously presented names, not proof that their calls remain in
    /// context. The platform intersects these with each packed request.
    pub fn historical_tool_names(&self) -> Vec<String> {
        self.environment
            .presented_tool_names()
            .into_iter()
            .filter(|raw| {
                ToolName::parse(raw)
                    .is_ok_and(|name| self.environment.runtime().model_tool_admitted(&name))
            })
            // Native controls used to stay in every active request. The single
            // slot can hide their schemas after use; keep their names available
            // to the history renderer, which intersects them with actual packed
            // calls. These names neither load schemas nor authorize execution.
            .chain(self.single_tool_slot.iter().map(|_| ()).chain(self.requested_tool_schemas.iter().map(|_| ())).flat_map(|()| {
                self.available_tools().into_iter()
                    .filter(|name| is_controller_tool(name.as_str()))
                    .map(|name| name.to_string())
            }))
            .flat_map(|native| {
                if self.uses_tool_interface_v2() {
                    local_ai_core::tool_interface::route(&native).map_or_else(
                        || vec![native.clone()],
                        |(family, _)| vec![native.clone(), family.into()],
                    )
                } else {
                    vec![native]
                }
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Handle discovery locally or return a typed action proposal. The null
    /// value used by the private admission seam is never an execution result.
    pub fn propose(
        &mut self,
        call: &ToolCallProposal,
    ) -> Result<CumulativeToolProposalDisposition, CumulativeToolSurfaceError> {
        if call.name == CATALOG_AUTO_SEARCH_TOOL {
            return Ok(CumulativeToolProposalDisposition::ControllerResult {
                result: json!({"status":"failed","error_code":"tool_retired",
                    "execution_state":"not_executed","recoverable":true,
                    "instruction":"Choose from the current tool list. Use catalog.explore for an exact tool's guide when available."}),
            });
        }
        self.propose_with_semantic_selector(call, None, 0)
    }

    /// Route a plain-language catalog search through the optional isolated
    /// semantic selector before activating a schema. Exact tool-name searches
    /// and one-candidate searches stay deterministic and never spend a model
    /// turn. A selector may recommend only one ID from the current shortlist.
    #[allow(clippy::too_many_lines)]
    pub fn propose_with_semantic_selector(
        &mut self,
        call: &ToolCallProposal,
        selector: Option<&mut dyn CumulativeSemanticToolSelector>,
        observed_at_ms: i64,
    ) -> Result<CumulativeToolProposalDisposition, CumulativeToolSurfaceError> {
        if (self.single_tool_slot.is_some() || self.requested_tool_schemas.is_some())
            && (matches!(call.name.as_str(), CATALOG_SEARCH_TOOL | CATALOG_LOAD_TOOL | permanent::EXPLORE_TOOL)
                || cfg!(test) && call.name == CATALOG_AUTO_SEARCH_TOOL)
        {
            return self.single_discovery(call, selector, observed_at_ms);
        }
        if let Some(feedback) = self.unavailable_browser_target_feedback(call) {
            return Ok(feedback);
        }
        if self.permanent_guidance()
            && let Some(feedback) = self.unavailable_resource_feedback(&call.name) {
            return Ok(feedback);
        }
        if self.permanent_guidance() && !is_controller_tool(&call.name) {
            let name = ToolName::parse(&call.name)
                .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
            if self.single_definition(&name).is_some() {
                return Ok(CumulativeToolProposalDisposition::ActionProposal {
                    proposal: CumulativeDiscoveredToolProposal {
                        call_id: call.call_id,
                        catalog_revision: self.environment.runtime().catalog.revision(),
                        name,
                        arguments: call.arguments.clone(),
                    },
                });
            }
            return Ok(CumulativeToolProposalDisposition::ControllerResult { result: json!({
                "status":"failed", "error_code":"tool_unavailable", "recoverable":true,
                "execution_state":"not_executed", "tool":call.name,
                "instruction":"This operation is unknown, disabled or missing a current prerequisite. Exploration supplies usage guidance only and cannot enable it. No action executed."
            }) });
        }
        // These small state-applicable actions carry their full schema eagerly.
        // Direct admission still uses the qualified catalog and normal execution
        // validation; no slot, auto-load retry or implicit action is introduced.
        if self.direct_simple_tool(&call.name) {
            let name=ToolName::parse(&call.name).map_err(|_|CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
            if self.single_definition(&name).is_none() {
                let reason=self.resource_availability.as_ref().and_then(|r|r.unavailable_tools.get(&call.name)).cloned().unwrap_or_else(||"This tool is not currently available in the qualified catalog.".into());
                return Ok(CumulativeToolProposalDisposition::ControllerResult {result:json!({"status":"failed","error_code":"tool_prerequisite_unavailable","recoverable":true,"tool":call.name,"message":reason,"instruction":"No action executed. This direct tool needs no catalog.load. Use the current resource state; an old browser session may already be closed or absent."})});
            }
            return Ok(CumulativeToolProposalDisposition::ActionProposal {proposal:CumulativeDiscoveredToolProposal {call_id:call.call_id,catalog_revision:self.environment.runtime().catalog.revision(),name,arguments:call.arguments.clone()}});
        }
        if let Some(slot) = &self.single_tool_slot
            && slot.selected.as_ref().is_none_or(|name| name.as_str() != call.name)
            && !(self.direct_plan_read() && call.name==crate::cumulative_tactical_plan::PLAN_READ_TOOL
                && ToolName::parse(&call.name).ok().is_some_and(|n|self.single_definition(&n).is_some()))
            && !(self.direct_goal_controls() && crate::cumulative_goal_control::is_goal_control(&call.name)
                && ToolName::parse(&call.name).ok().is_some_and(|n|self.single_definition(&n).is_some()))
        {
            return Ok(CumulativeToolProposalDisposition::ControllerResult {
                result: json!({"status":"failed","error_code":"tool_schema_not_loaded","recoverable":true,
                    "instruction":"Search for the intended operation to load its schema. No action executed."}),
            });
        }
        if self.requested_tool_schemas.is_some() {
            if !self.requested_contains(&call.name) {
                if let Some(feedback) = self.unavailable_resource_feedback(&call.name) {
                    return Ok(feedback);
                }
                if self.owner_monitored
                    && self.requested_tool_schemas.as_ref().is_some_and(|p| p.auto_load_on_miss && p.automatic_lru && p.direct_name_loading && p.slot_capacity.is_some())
                    && !is_controller_tool(&call.name)
                    && ToolName::parse(&call.name).ok().is_some_and(|name| self.single_definition(&name).is_some())
                {
                    // Loading changes presentation only. The experiment may
                    // return the original proposal through ordinary typed
                    // preparation and scoped execution, never an inline action.
                    let load = ToolCallProposal { call_id:call.call_id, name:CATALOG_LOAD_TOOL.into(), arguments:json!({"name":call.name}) };
                    let loaded = self.load_slots(&load)?;
                    if let CumulativeToolProposalDisposition::ControllerResult { mut result } = loaded {
                        if result["status"] == "passed" {
                            if self.auto_execute_on_load() {
                                return self.loaded_action_proposal(call, &result);
                            }
                            result["status"] = json!("retry_required");
                            result["reason"] = json!("tool_loaded_for_retry");
                            result["requested_tool"] = json!(call.name);
                            result["auto_loaded"] = json!(true);
                            result["recoverable"] = json!(true);
                            result["instruction"] = json!("Tool loaded automatically; no project action executed. replaced lists old/new tool names; loaded_tool_slots.loaded lists tools now loaded. Its full current definition is supplied next request. Retry this tool directly using that schema; do not call catalog.load again. Original arguments were not validated, queued or executed. Resource prerequisites and scoped validation still apply.");
                        }
                        return Ok(CumulativeToolProposalDisposition::ControllerResult { result });
                    }
                    return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
                }
                return Ok(CumulativeToolProposalDisposition::ControllerResult {
                    result: json!({"status":"failed","error_code":"tool_schema_not_loaded",
                        "recoverable":true,"instruction":if self.permanent_guidance() {"Read its usage guide with catalog.explore(name=EXACT_NAME), then use the supplied schema. No action executed."} else if self.direct_name_loading() {"Load its exact name with catalog.load. No action executed."} else {"Request this operation through catalog.search. No action executed."}}),
                });
            }
            // Other pending requests may outlive the runtime's cache entries.
            // Rebind the exact admitted operation without executing it.
            if !is_controller_tool(&call.name) {
                let name = ToolName::parse(&call.name)
                    .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
                self.focus_requested_tool(&name)?;
            }
        }
        if self.automatic_recommendation_limit == 0 && call.name == CATALOG_AUTO_SEARCH_TOOL {
            return Ok(CumulativeToolProposalDisposition::ControllerResult {
                result: json!({"status":"failed", "error_code":"automatic_search_disabled",
                    "instruction":"Use catalog.search for manual discovery."}),
            });
        }
        if self.state_version >= AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION {
            if matches!(
                call.name.as_str(),
                CATALOG_SEARCH_TOOL | CATALOG_AUTO_SEARCH_TOOL | CATALOG_LOAD_TOOL
            ) {
                self.automatic_discovery = None;
            }
            if matches!(
                call.name.as_str(),
                CATALOG_SEARCH_TOOL | CATALOG_AUTO_SEARCH_TOOL | CATALOG_LOAD_TOOL
            ) {
                self.clear_routed_route();
                self.post_discovery_tool = None;
                self.post_discovery_allows_load = false;
            } else if !is_controller_tool(&call.name)
                && self
                    .selected_tools()
                    .iter()
                    .any(|name| name.as_str() == call.name)
            {
                let name = ToolName::parse(&call.name)
                    .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
                let catalog_revision = self.environment.runtime().catalog.revision();
                self.environment
                    .runtime()
                    .catalog
                    .tool_definition(catalog_revision, &name)?;
                self.clear_routed_route();
                self.post_discovery_tool = None;
                self.post_discovery_allows_load = false;
                return Ok(CumulativeToolProposalDisposition::ActionProposal {
                    proposal: CumulativeDiscoveredToolProposal {
                        call_id: call.call_id,
                        catalog_revision,
                        name,
                        arguments: call.arguments.clone(),
                    },
                });
            }
        }
        if !self.routed_tools.is_empty() {
            if self.state_version >= MODEL_DIRECTED_DISCOVERY_STATE_VERSION
                && call.name == CATALOG_SEARCH_TOOL
                && self.route_allows_reselection()
            {
                self.clear_routed_route();
            } else if call.name == WORK_SELECT_TOOL && self.route_allows_reselection() {
                return self.select_work(call);
            } else {
                let name = ToolName::parse(&call.name).map_err(|_| {
                    CumulativeToolSurfaceError::PostDiscoveryToolMismatch {
                        expected: routed_tool_names(&self.routed_tools),
                        actual: call.name.clone(),
                    }
                })?;
                if !self.routed_tools.contains(&name) {
                    return Err(CumulativeToolSurfaceError::PostDiscoveryToolMismatch {
                        expected: routed_tool_names(&self.routed_tools),
                        actual: call.name.clone(),
                    });
                }
                let catalog_revision = self.environment.runtime().catalog.revision();
                self.environment
                    .runtime()
                    .catalog
                    .tool_definition(catalog_revision, &name)?;
                if !self.environment.runtime().model_tool_admitted(&name) {
                    return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
                }
                if self.leased_route_is_active() {
                    self.routed_action_consumed = true;
                } else {
                    self.clear_routed_route();
                }
                return Ok(CumulativeToolProposalDisposition::ActionProposal {
                    proposal: CumulativeDiscoveredToolProposal {
                        call_id: call.call_id,
                        catalog_revision,
                        name,
                        arguments: call.arguments.clone(),
                    },
                });
            }
        }
        if let Some(expected) = &self.post_discovery_tool
            && call.name != expected.as_str()
            && !(self.post_discovery_allows_load
                && call.name
                    == if self.state_version >= REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION {
                        CATALOG_SEARCH_TOOL
                    } else {
                        CATALOG_LOAD_TOOL
                    })
        {
            return Err(CumulativeToolSurfaceError::PostDiscoveryToolMismatch {
                expected: expected.to_string(),
                actual: call.name.clone(),
            });
        }
        if call.name == WORK_SELECT_TOOL {
            if self.state_version >= MODEL_DIRECTED_DISCOVERY_STATE_VERSION {
                return Ok(CumulativeToolProposalDisposition::ControllerResult {
                    result: json!({
                        "status": "failed",
                        "error_code": "work_selection_retired",
                        "recoverable": true,
                        "instruction": "Call an active action directly, or call catalog.search with a plain-language description of the immediate operation. Use an empty required_capabilities list unless the controller supplied an exact capability name.",
                    }),
                });
            }
            return self.select_work(call);
        }
        if self.state_version >= MODEL_DIRECTED_DISCOVERY_STATE_VERSION
            && call.name == CATALOG_SEARCH_TOOL
        {
            // The model's query supersedes an advisory plan-area route. The
            // unchanged plan remains authoritative; search only changes which
            // qualified action schema is presented for the next turn.
            self.clear_routed_route();
        }
        let automatic = cfg!(test) && call.name == CATALOG_AUTO_SEARCH_TOOL;
        let mut effective_call = call.clone();
        if automatic {
            effective_call.name = CATALOG_SEARCH_TOOL.into();
            if let Some(count) = fixed_helper_recommendations() {
                if call.arguments.get("max_results").is_some() {
                    return Ok(CumulativeToolProposalDisposition::ControllerResult {
                        result: json!({"status":"failed", "error_code":"platform_owned_recommendation_count"}),
                    });
                }
                effective_call.arguments["max_results"] = json!(count);
            }
        }
        let mut semantic_route = None;
        let mut ranked_tools = Vec::new();
        let recommendation_limit =
            if self.state_version >= RANKED_AUTOMATIC_RECOMMENDATIONS_STATE_VERSION {
                self.automatic_recommendation_limit
            } else {
                1
            };
        if (automatic
            || call.name == CATALOG_SEARCH_TOOL
                && self.state_version < AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION)
            && let Some(selector) = selector
            && let Ok(requested) =
                serde_json::from_value::<ToolSearchRequest>(effective_call.arguments.clone())
            && let Ok((catalog_revision, candidates, discovery_status)) =
                crate::cumulative_catalog_discovery::tool_shortlist(&self.environment.runtime().catalog, &requested, |name| {
                    self.environment.runtime().model_tool_admitted(name)
                        && self.resource_applicable(name)
                        && (!automatic || self.automatic_recommendation_ready(name))
                }, recommendation_limit)
        {
            let exact = ToolName::parse(requested.query.trim().to_owned())
                .ok()
                .filter(|name| candidates.iter().any(|candidate| &candidate.name == name));
            let selection = if let Some(tool) = exact.filter(|_| !automatic || fixed_helper_recommendations().is_none() || crate::cumulative_catalog_discovery::configured() && recommendation_limit==1) {
                Some((vec![tool], None, "exact_name"))
            } else if let [candidate] = candidates.as_slice() {
                Some((vec![candidate.name.clone()], None, "single_candidate"))
            } else if candidates.is_empty() {
                None
            } else {
                selector.bind_catalog(&self.environment.runtime().catalog);
                match selector.select_tools(
                    catalog_revision,
                    &requested.query,
                    &candidates,
                    recommendation_limit,
                    observed_at_ms,
                ) {
                    Ok(Some(selection)) => {
                        let mut tools = vec![selection.tool];
                        tools.extend(selection.additional_tools);
                        let valid = tools.len() <= recommendation_limit
                            && (fixed_helper_recommendations().is_none() || tools.len() == recommendation_limit.min(candidates.len()))
                            && tools
                                .iter()
                                .collect::<std::collections::BTreeSet<_>>()
                                .len()
                                == tools.len()
                            && tools.iter().all(|name| {
                                candidates.iter().any(|candidate| &candidate.name == name)
                            });
                        if valid {
                            Some((tools, Some(selection.evidence_sha256), "small_model"))
                        } else {
                            semantic_route = Some(json!({
                                "mode": "lexical_fallback",
                                "status": "rejected_out_of_set",
                                "original_query_sha256": Sha256Digest::hash(requested.query.as_bytes()),
                                "catalog_revision": catalog_revision,
                                "candidate_count": candidates.len(),
                                "rejected_tools": tools,
                                "selection_evidence_sha256": selection.evidence_sha256,
                            }));
                            None
                        }
                    }
                    Ok(None) => None,
                    Err(detail) => {
                        let detail = detail.chars().take(512).collect::<String>();
                        semantic_route = Some(json!({
                            "mode": "lexical_fallback",
                            "status": if selector.temporarily_busy() { "helper_busy" } else { "router_failed" },
                            "original_query_sha256": Sha256Digest::hash(requested.query.as_bytes()),
                            "catalog_revision": catalog_revision,
                            "candidate_count": candidates.len(),
                            "failure": detail,
                        }));
                        None
                    }
                }
            };
            if let Some((tools, evidence_sha256, mode)) = selection {
                effective_call.arguments["query"] = Value::String(tools[0].to_string());
                semantic_route = Some(json!({
                    "mode": mode,
                    "original_query_sha256": Sha256Digest::hash(requested.query.as_bytes()),
                    "catalog_revision": catalog_revision,
                    "candidate_count": candidates.len(),
                    "selected_tool": tools[0],
                    "selected_tools": tools,
                    "recommendation_limit": recommendation_limit,
                    "selection_evidence_sha256": evidence_sha256,
                }));
                ranked_tools = tools;
            }
            if let Some(discovery)=discovery_status {
                let route=semantic_route.get_or_insert_with(||json!({"mode":"existing_search_fallback"}));
                route["catalog_discovery"]=discovery;
            }
        }
        self.environment.runtime_mut().pending = None;
        // Automatic advice never mutates the loaded schema set. Explicit
        // catalog.load owns schema activation in the direct-name workflow.
        if automatic && self.direct_name_loading() {
            let requested=match serde_json::from_value::<ToolSearchRequest>(effective_call.arguments.clone()) {
                Ok(requested)=>requested,
                Err(error)=>return Ok(CumulativeToolProposalDisposition::ControllerResult {
                    result:json!({"status":"failed","error_code":"invalid_discovery_arguments","message":error.to_string()})}),
            };
            if ranked_tools.is_empty() {
                ranked_tools=self.environment.runtime().catalog.search(&requested)?.matches.into_iter()
                    .map(|m|m.tool.descriptor.name).filter(|name|self.environment.runtime().model_tool_admitted(name)
                        && self.resource_applicable(name) && self.automatic_recommendation_ready(name))
                    .take(recommendation_limit.max(1)).collect();
            }
            let result=json!({"status":"passed","discovery_mode":"automatic",
                "recommended_tools":ranked_tools,"activated_tools":[],"already_active_tools":[],
                "deferred_tools":ranked_tools,"semantic_router":semantic_route,
                "catalog_revision":self.environment.runtime().catalog.revision(),
                "instruction":if self.auto_execute_on_load() {"Recommendations are names only. Call the chosen tool directly; its definition loads automatically and the same call is validated and executed. Search itself executes no project action."} else {"Recommendations are names only. Use catalog.load(name=NAME) for the chosen tool; an already-loaded tool may be called directly. Search executes no project action."}});
            self.automatic_discovery=Some(AutomaticToolDiscovery {
                intent_sha256:Sha256Digest::hash(call.arguments["query"].as_str().unwrap_or("").as_bytes()),
                catalog_revision:self.environment.runtime().catalog.revision(),result:result.clone(),
            });
            return Ok(CumulativeToolProposalDisposition::ControllerResult {result});
        }
        let mut result = match self.environment.execute(&effective_call, &mut || false) {
            Ok(result) => result,
            Err(
                error @ (DynamicCatalogEnvironmentError::Json(_)
                | DynamicCatalogEnvironmentError::Identity(_)),
            ) => {
                return Ok(CumulativeToolProposalDisposition::ControllerResult {
                    result: json!({
                        "status": "failed",
                        "error_code": "invalid_discovery_arguments",
                        "message": error.to_string(),
                        "recoverable": true,
                    }),
                });
            }
            Err(error) => return Err(error.into()),
        };
        if self.state_version >= REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION
            && effective_call.name == CATALOG_SEARCH_TOOL
            && (automatic || self.state_version < AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION)
        {
            project_single_recommendation_search_result(&mut result);
        }
        if automatic && ranked_tools.len() > 1 && result["status"] == "passed" {
            self.activate_ranked_recommendations(&mut result, &ranked_tools)?;
        }
        if let Some(route) = semantic_route {
            result["semantic_router"] = route;
        }
        if self.state_version >= AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION
            && effective_call.name == CATALOG_SEARCH_TOOL
        {
            result["discovery_mode"] = json!(if automatic { "automatic" } else { "manual" });
            if !automatic {
                result["instruction"] = json!(
                    "Manual search: choose an active match, or load an exact deferred tool. The small-model selector was not used. Searching executes no project action."
                );
            }
        }
        if let Some(proposal) = self.environment.runtime_mut().pending.take() {
            self.post_discovery_tool = None;
            self.post_discovery_allows_load = false;
            self.clear_routed_route();
            Ok(CumulativeToolProposalDisposition::ActionProposal { proposal })
        } else {
            let prior_tool = self.post_discovery_tool.clone();
            let prior_allows_load = self.post_discovery_allows_load;
            self.post_discovery_tool = if automatic
                && self.state_version >= RANKED_AUTOMATIC_RECOMMENDATIONS_STATE_VERSION
                && recommendation_limit > 1
            {
                None
            } else {
                discovery_handoff(&effective_call, &result)?
            };
            self.post_discovery_allows_load = effective_call.name == CATALOG_SEARCH_TOOL
                && self.post_discovery_tool.is_some()
                && (self.state_version >= REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION
                    || result["deferred_tools"]
                        .as_array()
                        .is_some_and(|tools| !tools.is_empty()));
            if call.name == CATALOG_LOAD_TOOL
                && self.post_discovery_tool.is_none()
                && prior_allows_load
            {
                self.post_discovery_tool = prior_tool;
                self.post_discovery_allows_load = true;
            } else if call.name == CATALOG_SEARCH_TOOL
                && self.state_version >= REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION
                && self.post_discovery_tool.is_none()
                && prior_allows_load
            {
                // A failed or empty refinement must not discard the last
                // executable recommendation. The model may clarify again or
                // use the still-valid prior action.
                self.post_discovery_tool = prior_tool;
                self.post_discovery_allows_load = true;
            }
            if call.name == CATALOG_AUTO_SEARCH_TOOL
                && self.state_version >= RANKED_AUTOMATIC_RECOMMENDATIONS_STATE_VERSION
                && recommendation_limit > 1
                && result["status"] == "passed"
                && let Some(query) = call.arguments["query"].as_str()
            {
                // Retain the model's explicit advisory choices as their own
                // intent, without pinning any one choice. The production
                // opener preserves this handoff until the next model call.
                self.automatic_discovery = Some(AutomaticToolDiscovery {
                    intent_sha256: Sha256Digest::hash(query.as_bytes()),
                    catalog_revision: self.environment.runtime().catalog.revision(),
                    result: result.clone(),
                });
            }
            Ok(CumulativeToolProposalDisposition::ControllerResult { result })
        }
    }

    fn activate_ranked_recommendations(
        &mut self,
        result: &mut Value,
        tools: &[ToolName],
    ) -> Result<(), CumulativeToolSurfaceError> {
        let revision = self.environment.runtime().catalog.revision();
        let mut attempts = Vec::new();
        // Touch each chosen schema, including already-active choices, so old
        // cache order cannot evict the primary recommendation while loading
        // its alternatives. The ordinary count/byte limits remain enforced.
        for tool in tools {
            let loaded = self.environment.execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"name":tool}),
                },
                &mut || false,
            )?;
            attempts.push(loaded);
        }
        let definitions = self.environment.tool_definitions();
        let active = tools
            .iter()
            .filter(|tool| {
                definitions
                    .iter()
                    .any(|definition| definition.name == tool.as_str())
            })
            .cloned()
            .collect::<Vec<_>>();
        let mut matches = Vec::new();
        for tool in &active {
            let exact = self
                .environment
                .runtime()
                .catalog
                .search(&ToolSearchRequest {
                    query: tool.to_string(),
                    required_capabilities: Vec::new(),
                    max_results: 1,
                })?;
            matches.extend(exact.matches);
        }
        result["result"]["matches"] = serde_json::to_value(matches)
            .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
        result["activated_tools"] = json!(active);
        result["already_active_tools"] = json!([]);
        result["deferred_tools"] = json!([]);
        result["effective_max_results"] = json!(tools.len());
        result["ranked_activation_attempts"] = json!(attempts);
        result["catalog_revision"] = json!(revision);
        result["instruction"] = json!(
            "Choose the active recommendation that fits the immediate operation and current state. Automatic search executes no project action. Use catalog.search for manual discovery or catalog.auto_search for fresh recommendations."
        );
        Ok(())
    }

    #[cfg(test)]
    pub fn automatic_discovery(&self) -> Option<&AutomaticToolDiscovery> {
        self.automatic_discovery.as_ref()
    }

    #[cfg(test)]
    pub fn prepare_automatic_discovery(
        &mut self,
        query: &str,
        selector: &mut dyn CumulativeSemanticToolSelector,
        observed_at_ms: i64,
    ) -> Result<(), CumulativeToolSurfaceError> {
        // A selected operation stays available until the model searches for
        // another. Automatic initial discovery remains available, as does an
        // explicit mode=auto search at any later step.
        if self.single_tool_slot.as_ref().is_some_and(|slot| slot.selected.is_some()) {
            return Ok(());
        }
        if self.requested_tool_schemas.as_ref().is_some_and(|pending| {
            pending.read_patch_session && !pending.automatic.iter().any(|name| name.as_str() == "file.patch")
                || pending.active.iter().any(|name| !pending.automatic.contains(name))
        }) {
            // Explicit pending requests own their schemas. An initial automatic
            // recommendation must not add unrelated definitions over them.
            // Unused automatic advice is not an explicit pending operation.
            return Ok(());
        }
        if self.automatic_recommendation_limit == 0
            || self.state_version < AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION
            || self.post_discovery_tool.is_some()
            || (!self.owner_monitored
                && matches!(
                    self.tactical_plan_tool_mode,
                    TacticalPlanToolMode::StrategySet
                        | TacticalPlanToolMode::StrategyAdvance
                        | TacticalPlanToolMode::Set
                ))
            || query.trim().is_empty()
            || query.len() > 2048
        {
            return Ok(());
        }
        let intent_sha256 = Sha256Digest::hash(query.as_bytes());
        let catalog_revision = self.environment.runtime().catalog.revision();
        if self.automatic_discovery.as_ref().is_some_and(|prior| {
            prior.intent_sha256 == intent_sha256
                && prior.catalog_revision == catalog_revision
                && prior.result["activated_tools"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .chain(
                        prior.result["already_active_tools"]
                            .as_array()
                            .into_iter()
                            .flatten(),
                    )
                    .all(|name| {
                        name.as_str().is_some_and(|name| {
                            self.environment
                                .tool_definitions()
                                .iter()
                                .any(|definition| definition.name == name)
                        })
                    })
        }) {
            return Ok(());
        }
        let prior_route = (
            self.routed_tools.clone(),
            self.routed_work_area,
            self.routed_action_consumed,
            self.plan_bound_route,
            self.plan_bound_work_areas.clone(),
        );
        let disposition = self.propose_with_semantic_selector(
            &ToolCallProposal {
                call_id: local_ai_core::MessageId::new(),
                name: CATALOG_AUTO_SEARCH_TOOL.into(),
                arguments: if fixed_helper_recommendations().is_some() {
                    json!({"query":query,"required_capabilities":[]})
                } else {
                    json!({"query":query,"required_capabilities":[],
                        "max_results":if self.requested_tool_schemas.is_some() { self.automatic_recommendation_limit } else { 1 }})
                },
            },
            Some(selector),
            observed_at_ms,
        )?;
        let CumulativeToolProposalDisposition::ControllerResult { result } = disposition else {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        };
        (
            self.routed_tools,
            self.routed_work_area,
            self.routed_action_consumed,
            self.plan_bound_route,
            self.plan_bound_work_areas,
        ) = prior_route;
        self.automatic_discovery = Some(AutomaticToolDiscovery {
            intent_sha256,
            catalog_revision,
            result,
        });
        // This prepares schemas, never an exclusive next operation. A manual
        // search gets precedence until the model consumes or changes it.
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn select_work(
        &mut self,
        call: &ToolCallProposal,
    ) -> Result<CumulativeToolProposalDisposition, CumulativeToolSurfaceError> {
        let request = match serde_json::from_value::<ModelWorkSelectionRequest>(
            call.arguments.clone(),
        ) {
            Ok(request)
                if request.outcome.trim() == request.outcome
                    && !request.outcome.is_empty()
                    && !request.outcome.contains(['\n', '\r'])
                    && request.outcome.len() <= 256 =>
            {
                request
            }
            Ok(_) | Err(_) => {
                return Ok(CumulativeToolProposalDisposition::ControllerResult {
                    result: json!({
                        "status": "failed",
                        "error_code": "invalid_work_selection",
                        "recoverable": true,
                        "instruction": "Choose one listed area and a nonempty single-line immediate outcome of at most 256 bytes.",
                    }),
                });
            }
        };
        let refines_plan_route =
            self.plan_bound_route && self.state_version >= HIERARCHICAL_PLAN_STATE_VERSION;
        let matches_plan_area = self.plan_bound_work_areas.contains(&request.area);
        let adaptively_overrides_plan_route = refines_plan_route
            && if self.plan_bound_work_areas.is_empty() {
                !self.routed_tools.iter().any(|name| {
                    model_work_area_routes_action(
                        request.area,
                        name,
                        self.capability_index.get(name),
                    )
                })
            } else {
                !matches_plan_area
            };
        if adaptively_overrides_plan_route && self.state_version < ADAPTIVE_PLAN_ROUTE_STATE_VERSION
        {
            return Ok(CumulativeToolProposalDisposition::ControllerResult {
                result: json!({
                    "status": "failed",
                    "error_code": "plan_area_mismatch",
                    "recoverable": true,
                    "area": request.area,
                    "outcome": request.outcome,
                    "instruction": "Refine within the active plan step's listed capability area; use plan.update for a meaningful step transition.",
                }),
            });
        }
        let prior_route = self.routed_tools.clone();
        let recent_successful_action = self
            .recent_settled_tool_outcomes
            .last()
            .filter(|outcome| outcome.passed)
            .map(|outcome| outcome.tool.clone());
        let search = ToolSearchRequest {
            query: request.outcome.clone(),
            required_capabilities: Vec::new(),
            max_results: 32,
        };
        let mut ranked_actions = self
            .environment
            .runtime()
            .catalog
            .search_matching_names(&search, |name| {
                model_work_area_routes_action(request.area, name, self.capability_index.get(name))
                    && self.environment.runtime().model_tool_admitted(name)
                    && (self.draft_append_ready != Some(false)
                        || !draft_tool_requires_open_draft(name.as_str()))
            })?
            .matches
            .into_iter()
            .map(|matched| (matched.tool.descriptor.name, matched.relevance_score))
            .collect::<Vec<_>>();

        // If an information route is explicitly reselected after use, prefer
        // a relevant alternative before repeating the same surface. This is a
        // bounded novelty signal, not a ban: prior actions remain candidates
        // when they are still the strongest or only match.
        let deprioritized_action = self
            .routed_action_consumed
            .then_some(recent_successful_action)
            .flatten();
        if let Some(deprioritized) = &deprioritized_action {
            ranked_actions.sort_by_key(|(name, _)| name == deprioritized);
        }

        // Some areas have a valid entry action whose descriptor cannot share
        // words with every concrete owner subject (research is the canonical
        // example). Add those actions only as fallback candidates after
        // semantic/lexical matches; they no longer override useful matches.
        let fallback_area = match request.area {
            ModelWorkArea::Run => Some(CumulativeCapabilityArea::Run),
            ModelWorkArea::Research => Some(CumulativeCapabilityArea::Research),
            ModelWorkArea::Git => Some(CumulativeCapabilityArea::Git),
            _ => None,
        };
        if let Some(area) = fallback_area {
            for raw in preferred_entry_action_names(area) {
                let Ok(name) = ToolName::parse(*raw) else {
                    continue;
                };
                if !ranked_actions
                    .iter()
                    .any(|(candidate, _)| candidate == &name)
                    && model_work_area_routes_action(
                        request.area,
                        &name,
                        self.capability_index.get(&name),
                    )
                    && self.environment.runtime().model_tool_admitted(&name)
                    && self
                        .environment
                        .runtime()
                        .catalog
                        .tool_definition(self.environment.runtime().catalog.revision(), &name)
                        .is_ok()
                {
                    ranked_actions.push((name, 0));
                }
            }
        }
        let mut selected_actions = ranked_actions
            .iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        // Stable entry actions protect a generic first move, but must not make
        // qualified follow-up tools unreachable. An exact action name is an
        // unambiguous request (for example, a retained job handle followed by
        // process.job.status or an interactive terminal start). It may lead
        // the route only when its current area, phase, and catalog definition
        // all remain valid. Controller-owned candidate actions fail this
        // admission check and therefore cannot use this escape hatch.
        let catalog_revision = self.environment.runtime().catalog.revision();
        if let Some(explicit) = self.capability_index.keys().find(|name| {
            outcome_mentions_tool(&request.outcome, name.as_str())
                && model_work_area_routes_action(
                    request.area,
                    name,
                    self.capability_index.get(*name),
                )
                && self.environment.runtime().model_tool_admitted(name)
                && self
                    .environment
                    .runtime()
                    .catalog
                    .tool_definition(catalog_revision, name)
                    .is_ok()
        }) {
            selected_actions.retain(|name| name != explicit);
            selected_actions.insert(0, explicit.clone());
        }
        // A temporary override from a non-run plan route has no retained
        // process handle, so status/cancel actions cannot be its first useful
        // move. Prefer the stable run entry actions ahead of free-text matches;
        // an explicitly named action can still rotate to the front below.
        // This selects schemas only and preserves every normal argument,
        // capability, isolation, and execution admission check.
        if adaptively_overrides_plan_route && request.area == ModelWorkArea::Run {
            let catalog_revision = self.environment.runtime().catalog.revision();
            let mut preferred = preferred_entry_action_names(CumulativeCapabilityArea::Run)
                .iter()
                .filter_map(|raw| ToolName::parse(*raw).ok())
                .filter(|name| {
                    model_work_area_accepts(request.area, self.capability_index.get(name))
                        && self.environment.runtime().model_tool_admitted(name)
                        && self
                            .environment
                            .runtime()
                            .catalog
                            .tool_definition(catalog_revision, name)
                            .is_ok()
                })
                .collect::<Vec<_>>();
            preferred.append(&mut selected_actions);
            let mut seen = std::collections::BTreeSet::new();
            preferred.retain(|name| seen.insert(name.clone()));
            selected_actions = preferred;
        }
        if self.draft_append_ready == Some(false)
            && selected_actions
                .iter()
                .any(|name| name.as_str() == DRAFT_APPEND_TOOL)
        {
            let begin = ToolName::parse(DRAFT_BEGIN_TOOL)
                .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
            let catalog_revision = self.environment.runtime().catalog.revision();
            if !self.environment.runtime().model_tool_admitted(&begin)
                || self
                    .environment
                    .runtime()
                    .catalog
                    .tool_definition(catalog_revision, &begin)
                    .is_err()
            {
                return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
            }
            for name in &mut selected_actions {
                if name.as_str() == DRAFT_APPEND_TOOL {
                    name.clone_from(&begin);
                }
            }
            let mut seen = std::collections::BTreeSet::new();
            selected_actions.retain(|name| seen.insert(name.clone()));
        }
        if refines_plan_route
            && request.area == ModelWorkArea::Code
            && self
                .routed_tools
                .iter()
                .any(|name| name.as_str() == DRAFT_BEGIN_TOOL)
            && selected_actions
                .iter()
                .any(|name| name.as_str() == DRAFT_BEGIN_TOOL)
        {
            // A plan-bound new-code step has already selected the durable
            // draft workspace.  Repeating `work.select` must not broaden that
            // step back to a one-shot whole-file write, which can spend an
            // entire max-thinking response before publishing any state.
            selected_actions.retain(|name| name.as_str() == DRAFT_BEGIN_TOOL);
        }
        if let Some(exact_index) = selected_actions
            .iter()
            .position(|name| outcome_mentions_tool(&request.outcome, name.as_str()))
        {
            selected_actions[..=exact_index].rotate_right(1);
        }
        selected_actions.truncate(3);
        if selected_actions.is_empty() {
            return Ok(CumulativeToolProposalDisposition::ControllerResult {
                result: json!({
                    "status": "failed",
                    "error_code": "no_applicable_work_action",
                    "recoverable": true,
                    "area": request.area,
                    "outcome": request.outcome,
                    "selected_actions": [],
                    "instruction": "No relevant action matched inside that area. Keep the area but state a more concrete immediate outcome, or use plan.update for a meaningful step transition.",
                }),
            });
        }
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.routed_tools = selected_actions;
        self.routed_work_area =
            (self.state_version >= LEASED_INFORMATION_ROUTE_STATE_VERSION).then_some(request.area);
        self.routed_action_consumed = false;
        // The first turn remains an exact, narrow handoff. Information routes
        // are leased only after that action is proposed; mutation routes clear
        // immediately, preserving the bounded one-shot behavior.
        self.plan_bound_route = false;
        self.plan_bound_work_areas.clear();
        let leased_information_route = request.area.leases_across_actions()
            && self.state_version >= LEASED_INFORMATION_ROUTE_STATE_VERSION;
        let instruction = if leased_information_route && adaptively_overrides_plan_route {
            "The best exact information-action schemas are active for the next turn as a temporary adaptive route inside the unchanged plan objective. Call one directly; do not select or search again yet. After it settles, this information route remains active for additional observations, with work.select available to change areas. The retained plan remains advisory; use plan.update only if the objective or execution step itself changes."
        } else if leased_information_route {
            "The best exact information-action schemas are active for the next turn. Call one directly; do not select or search again yet. After it settles, this information route remains active for additional observations, with work.select available to change areas and plan.update available when the retained step can advance."
        } else if adaptively_overrides_plan_route {
            "The best exact action schemas are active for the next turn as a temporary adaptive route inside the unchanged plan objective. Call one directly; do not select or search again. The retained plan remains advisory; use plan.update only if the objective or execution step itself changes."
        } else {
            "The best exact action schemas are active for the next turn. Call one directly; do not select or search again."
        };
        Ok(CumulativeToolProposalDisposition::ControllerResult {
            result: json!({
                "status": "passed",
                "error_code": null,
                "recoverable": false,
                "area": request.area,
                "outcome": request.outcome,
                "selected_actions": self.routed_tools,
                "recommendation_basis": {
                    "policy": "qualified_query_relevance_with_state_preconditions_and_settled_outcome_novelty_v1",
                    "maximum_candidates": 3,
                    "prior_route": prior_route,
                    "settled_action_deprioritized": deprioritized_action,
                    "recent_settled_outcomes": self.recent_settled_tool_outcomes,
                    "scores": ranked_actions.into_iter().filter(|(name, _)| {
                        self.routed_tools.contains(name)
                    }).map(|(name, relevance_score)| json!({
                        "name": name,
                        "query_relevance": relevance_score,
                    })).collect::<Vec<_>>(),
                },
                "plan_route_behavior": if adaptively_overrides_plan_route {
                    "temporary_adaptive_override"
                } else {
                    "refined_or_unbound"
                },
                "plan_objective_unchanged": refines_plan_route,
                "instruction": instruction,
            }),
        })
    }

    /// Admit one exact controller-required catalog action without making its
    /// schema part of the persistent dynamic surface. The ordinary pinned
    /// action path still performs capability, workspace, argument, attempt,
    /// and runtime checks before execution.
    pub fn propose_controller_constrained(
        &mut self,
        call: &ToolCallProposal,
        constraint: &ToolCallConstraint,
    ) -> Result<CumulativeToolProposalDisposition, CumulativeToolSurfaceError> {
        if call.name != constraint.name || call.arguments != constraint.arguments {
            return Err(CumulativeToolSurfaceError::ControllerConstraintMismatch);
        }
        let name = ToolName::parse(&call.name)
            .map_err(|_| CumulativeToolSurfaceError::ControllerConstraintMismatch)?;
        let catalog_revision = self.environment.runtime().catalog.revision();
        self.environment
            .runtime()
            .catalog
            .tool_definition(catalog_revision, &name)?;
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.clear_routed_route();
        Ok(CumulativeToolProposalDisposition::ActionProposal {
            proposal: CumulativeDiscoveredToolProposal {
                call_id: call.call_id,
                catalog_revision,
                name,
                arguments: call.arguments.clone(),
            },
        })
    }

    /// Retain this controller-generated receipt with each discovery response.
    /// It records requests and active/evicted contracts without granting tools.
    #[must_use]
    pub fn receipt(&self) -> Value {
        let mut receipt = json!({
            "version": 2,
            "scope": self.scope,
            "catalog_integrity_sha256": self.catalog_integrity_sha256,
            "catalog_revision": self.environment.runtime().catalog.revision(),
            "selected_tools": self.selected_tools(),
            "historical_tool_names": self.historical_tool_names(),
            "recorded_tool_requests": self.environment.recorded_requests(),
            "allows_additional_tool_requests": self.environment.allows_additional_tool_requests(),
            "post_discovery_tool": self.post_discovery_tool,
            "routed_tools": self.routed_tools,
            "routed_work_area": self.routed_work_area,
            "routed_action_consumed": self.routed_action_consumed,
            "plan_bound_work_areas": self.plan_bound_work_areas,
            "recent_settled_tool_outcomes": self.recent_settled_tool_outcomes,
        });
        if self.auto_execute_on_load() {
            receipt["automatic_loading"] = json!({"enabled":true,"owner_monitored":self.owner_monitored,
                "capacity":self.requested_tool_schemas.as_ref().and_then(|p|p.slot_capacity),
                "last_transition":self.requested_tool_schemas.as_ref().and_then(|p|p.last_automatic_load.as_ref())});
        }
        receipt
    }
}

fn current_model_plan_focus(focus: &PlanToolFocus) -> PlanToolFocus {
    let replacements = preferred_entry_action_names(CumulativeCapabilityArea::Git);
    let retained_names = focus
        .preferred_tools
        .iter()
        .filter(|name| !controller_owned_model_hidden_action(name))
        .collect::<Vec<_>>();
    let mut preferred_tools = Vec::with_capacity(focus.preferred_tools.len());
    for raw in &focus.preferred_tools {
        if controller_owned_model_hidden_action(raw) {
            if let Some(replacement) = replacements.iter().copied().find(|replacement| {
                !retained_names
                    .iter()
                    .any(|name| name.as_str() == *replacement)
                    && !preferred_tools.iter().any(|name| name == replacement)
            }) {
                preferred_tools.push(replacement.to_owned());
            }
        } else {
            let name = if legacy_writer_name(raw) {
                local_ai_tools::FILE_WRITE_TOOL.to_owned()
            } else {
                raw.clone()
            };
            if !preferred_tools.contains(&name) {
                preferred_tools.push(name);
            }
        }
    }
    PlanToolFocus {
        preferred_tools,
        allow_additional_tool_requests: focus.allow_additional_tool_requests,
        reason: focus.reason.clone(),
    }
}

#[allow(clippy::too_many_lines)]
fn restart_state_is_invalid(
    state: &CumulativeModelToolSurfaceState,
    scope: &CumulativeToolSurfaceScope,
    capability_index: &BTreeMap<ToolName, CumulativeToolCapabilityEntry>,
) -> bool {
    !matches!(
        state.version,
        LEGACY_CUMULATIVE_TOOL_SURFACE_STATE_VERSION
            | INITIALIZED_MODE_CUMULATIVE_TOOL_SURFACE_STATE_VERSION
            | TACTICAL_ACT_CUMULATIVE_TOOL_SURFACE_STATE_VERSION
            | POST_DISCOVERY_TOOL_STATE_VERSION
            | DEFERRED_DISCOVERY_LOAD_STATE_VERSION
            | COMPACT_WORK_INTERFACE_STATE_VERSION
            | PLAN_ROUTE_REFINEMENT_STATE_VERSION
            | HIERARCHICAL_PLAN_STATE_VERSION
            | HIERARCHICAL_TRANSITION_STATE_VERSION
            | HARD_PLAN_ROUTE_STATE_VERSION
            | ADAPTIVE_PLAN_ROUTE_STATE_VERSION
            | RESULT_GATED_TRANSITION_STATE_VERSION
            | REVISABLE_ACTION_ROUTE_STATE_VERSION
            | ONE_TURN_ACTION_ROUTE_STATE_VERSION
            | LEASED_INFORMATION_ROUTE_STATE_VERSION
            | CONTROLLER_OWNED_GIT_ROUTE_STATE_VERSION
            | ADAPTIVE_TOOL_BROKER_STATE_VERSION
            | MODEL_DIRECTED_DISCOVERY_STATE_VERSION
            | REFRESHABLE_SINGLE_RECOMMENDATION_STATE_VERSION
            | PULL_BASED_STAGE_ISSUE_STATE_VERSION
            | STATE_AWARE_STAGE_ISSUE_STATE_VERSION
            | AUTOMATIC_AND_MANUAL_DISCOVERY_STATE_VERSION
            | CACHE_BOUND_ACTION_SELECTION_STATE_VERSION
            | RANKED_AUTOMATIC_RECOMMENDATIONS_STATE_VERSION
            | IMPLEMENTATION_ISSUE_REPORT_STATE_VERSION
            | UNIFIED_FILE_WRITE_STATE_VERSION
            | SPLIT_CONTEXT_PROBLEMS_STATE_VERSION
            | CHECKLIST_STATE_VERSION
            | UNIFIED_TOOL_INTERFACE_STATE_VERSION
            | GOAL_CONTROL_STATE_VERSION
            | SINGLE_TOOL_SCHEMA_STATE_VERSION
            | CUMULATIVE_TOOL_SURFACE_STATE_VERSION
            | NUMBERED_ARGUMENT_STATE_VERSION
            | READABLE_ARGUMENT_STATE_VERSION
    ) || matches!(state.version, NUMBERED_ARGUMENT_STATE_VERSION | READABLE_ARGUMENT_STATE_VERSION) && !state.owner_monitored
        || state.single_tool_slot.is_some() && (state.version < SINGLE_TOOL_SCHEMA_STATE_VERSION || !state.owner_monitored)
        || state.requested_tool_schemas.as_ref().is_some_and(|pending| {
            state.version < REQUESTED_TOOL_SCHEMA_STATE_VERSION || !state.owner_monitored
                || state.single_tool_slot.is_some()
                || pending.active.iter().collect::<std::collections::BTreeSet<_>>().len() != pending.active.len()
                || pending.automatic.iter().collect::<std::collections::BTreeSet<_>>().len() != pending.automatic.len()
                || pending.automatic.iter().any(|name| !pending.active.contains(name))
                || match pending.slot_capacity {
                    None=>!pending.slots.is_empty(),
                    Some(capacity)=>!(1..=3).contains(&capacity) || pending.slots.len()!=capacity
                        || pending.slots.iter().flatten().any(|n|is_controller_tool(n.as_str()) || !pending.active.contains(n))
                        || pending.slots.iter().flatten().collect::<BTreeSet<_>>().len()!=pending.slots.iter().flatten().count(),
                }
                || pending.auto_execute_on_load && (!pending.auto_load_on_miss
                    || !pending.automatic_lru || !pending.direct_name_loading || pending.slot_capacity.is_none())
                || pending.active.iter().any(|name| {
                    name.as_str().starts_with("catalog.")
                        || controller_owned_model_hidden_action(name.as_str())
                        || (!capability_index.contains_key(name)
                            && crate::model_tool_definitions::catalog_control_definition(name.as_str()).is_none())
                })
        })
        || state.single_tool_slot.as_ref().and_then(|slot| slot.selected.as_ref()).is_some_and(|name| {
            name.as_str().starts_with("catalog.")
                || controller_owned_model_hidden_action(name.as_str())
                || (!capability_index.contains_key(name) && crate::model_tool_definitions::catalog_control_definition(name.as_str()).is_none())
        })
        || state.version == LEGACY_CUMULATIVE_TOOL_SURFACE_STATE_VERSION
        && state.tactical_plan_tool_mode != TacticalPlanToolMode::LegacyBoth
        || state.version < TACTICAL_ACT_CUMULATIVE_TOOL_SURFACE_STATE_VERSION
            && state.tactical_plan_tool_mode == TacticalPlanToolMode::Act
        || state.version >= TACTICAL_ACT_CUMULATIVE_TOOL_SURFACE_STATE_VERSION
            && state.tactical_plan_tool_mode == TacticalPlanToolMode::LegacyBoth
        || state.version < HIERARCHICAL_PLAN_STATE_VERSION
            && matches!(
                state.tactical_plan_tool_mode,
                TacticalPlanToolMode::StrategySet | TacticalPlanToolMode::StrategyAdvance
            )
        || state.version < POST_DISCOVERY_TOOL_STATE_VERSION && state.post_discovery_tool.is_some()
        || state.version >= CONTROLLER_OWNED_GIT_ROUTE_STATE_VERSION
            && state
                .post_discovery_tool
                .as_ref()
                .is_some_and(|name| controller_owned_model_hidden_action(name.as_str()))
        || state.version < DEFERRED_DISCOVERY_LOAD_STATE_VERSION && state.post_discovery_allows_load
        || state.version < PULL_BASED_STAGE_ISSUE_STATE_VERSION
            && state.pending_stage_issue_id.is_some()
        || state
            .pending_stage_issue_id
            .is_some_and(|issue_id| !issue_id.is_v7())
        || state.version < STATE_AWARE_STAGE_ISSUE_STATE_VERSION
            && state.inspected_stage_issue_id.is_some()
        || state
            .inspected_stage_issue_id
            .is_some_and(|issue_id| !issue_id.is_v7())
        || state.inspected_stage_issue_id.is_some()
            && state.inspected_stage_issue_id != state.pending_stage_issue_id
        || state.post_discovery_allows_load && state.post_discovery_tool.is_none()
        || state.version < COMPACT_WORK_INTERFACE_STATE_VERSION && !state.routed_tools.is_empty()
        || state.routed_tools.len()
            > if state.version >= ADAPTIVE_TOOL_BROKER_STATE_VERSION {
                3
            } else {
                2
            }
        || state
            .routed_tools
            .iter()
            .enumerate()
            .any(|(index, name)| state.routed_tools[..index].contains(name))
        || !state.routed_tools.is_empty()
            && (state.post_discovery_tool.is_some() || state.post_discovery_allows_load)
        || state.version < ADAPTIVE_TOOL_BROKER_STATE_VERSION
            && !state.plan_bound_work_areas.is_empty()
        || state.version < ADAPTIVE_TOOL_BROKER_STATE_VERSION
            && !state.recent_settled_tool_outcomes.is_empty()
        || state.recent_settled_tool_outcomes.len() > MAX_RECENT_SETTLED_TOOL_OUTCOMES
        || state.recent_settled_tool_outcomes.iter().any(|outcome| {
            controller_owned_model_hidden_action(outcome.tool.as_str())
                || !capability_index.contains_key(&outcome.tool)
        })
        || state.plan_bound_work_areas.len() > 2
        || state
            .plan_bound_work_areas
            .iter()
            .enumerate()
            .any(|(index, area)| state.plan_bound_work_areas[..index].contains(area))
        || !state.plan_bound_work_areas.is_empty()
            && (!state.plan_bound_route
                || !state.routed_tools.is_empty()
                || state.routed_work_area.is_some()
                || state.routed_action_consumed
                || state.post_discovery_tool.is_some()
                || state.post_discovery_allows_load)
        || state.plan_bound_route
            && state.routed_tools.is_empty()
            && state.plan_bound_work_areas.is_empty()
        || state.version < LEASED_INFORMATION_ROUTE_STATE_VERSION
            && (state.routed_work_area.is_some() || state.routed_action_consumed)
        || state.version >= LEASED_INFORMATION_ROUTE_STATE_VERSION
            && state.plan_bound_route
            && state.plan_bound_work_areas.is_empty()
            && (state.routed_work_area.is_some() || state.routed_action_consumed)
        || state.version >= LEASED_INFORMATION_ROUTE_STATE_VERSION
            && !state.plan_bound_route
            && state.routed_tools.is_empty()
            && state.routed_work_area.is_some()
        || state.version >= LEASED_INFORMATION_ROUTE_STATE_VERSION
            && !state.plan_bound_route
            && !state.routed_tools.is_empty()
            && state.routed_work_area.is_none()
        || state.routed_action_consumed
            && !state
                .routed_work_area
                .is_some_and(ModelWorkArea::leases_across_actions)
        || state.routed_work_area.is_some_and(|area| {
            state
                .routed_tools
                .iter()
                .any(|name| !model_work_area_routes_action(area, name, capability_index.get(name)))
        })
        || state.scope != *scope
        || state.catalog_integrity_sha256 == Sha256Digest::from_bytes([0; 32])
}

struct ProposalAdmission {
    unavailable_resources: BTreeSet<String>,
    unified_writer: bool,
    unified_tool_interface: bool,
    catalog: ToolCatalog,
    pending: Option<CumulativeDiscoveredToolProposal>,
    allow_controller_owned_actions: bool,
    draft_append_ready: Option<bool>,
}

impl ProposalAdmission {
    // Definition retention is separate from live-resource admission. Keep all
    // existing tool visibility rules, including retired/legacy tool hiding.
    fn model_tool_contract_admitted(&self, name: &ToolName) -> bool {
        (!self.unified_writer || !legacy_writer_name(name.as_str()))
            && (!self.unified_tool_interface || !matches!(name.as_str(), "file.edit" | "file.list"))
            && (self.allow_controller_owned_actions
                || !controller_owned_model_hidden_action(name.as_str()))
            && (self.draft_append_ready != Some(false)
                || !draft_tool_requires_open_draft(name.as_str()))
    }
}

impl QualificationToolRuntime for ProposalAdmission {
    type Error = CatalogError;

    fn catalog(&self) -> &ToolCatalog {
        &self.catalog
    }

    fn execute(
        &mut self,
        expected_catalog_revision: u64,
        name: &ToolName,
        arguments: &Value,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        self.admit(
            ToolCallProposal {
                call_id: MessageId::new(),
                name: name.to_string(),
                arguments: arguments.clone(),
            },
            expected_catalog_revision,
            name,
        )
    }

    fn execute_call(
        &mut self,
        expected_catalog_revision: u64,
        name: &ToolName,
        call: &ToolCallProposal,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        self.admit(call.clone(), expected_catalog_revision, name)
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        CodingVerifierStatus::NotRun
    }

    fn model_tool_admitted(&self, name: &ToolName) -> bool {
        !self.unavailable_resources.contains(name.as_str())
            && self.model_tool_contract_admitted(name)
    }

    fn model_active_step(&self) -> Option<&str> {
        if self.draft_append_ready == Some(false) {
            Some("no_open_draft")
        } else {
            (!self.allow_controller_owned_actions).then_some("ordinary_project_work")
        }
    }
}

impl ProposalAdmission {
    fn admit(
        &mut self,
        call: ToolCallProposal,
        expected_catalog_revision: u64,
        name: &ToolName,
    ) -> Result<Value, CatalogError> {
        self.catalog
            .tool_definition(expected_catalog_revision, name)?;
        debug_assert_eq!(call.name, name.as_str());
        self.pending = Some(CumulativeDiscoveredToolProposal {
            call_id: call.call_id,
            catalog_revision: expected_catalog_revision,
            name: name.clone(),
            arguments: call.arguments,
        });
        Ok(Value::Null)
    }
}

#[derive(Debug, Error)]
pub enum CumulativeToolSurfaceError {
    #[error("automatic recommendation count must be zero (off), one, three, four, or five")]
    InvalidRecommendationLimit,
    #[error("tool surface does not match the active owner, task and plan node")]
    ChangedPlanScope,
    #[error("tool surface restart state does not match the active scope and catalog")]
    InvalidRestartState,
    #[error("the active plan node has no tool focus")]
    MissingPlanToolFocus,
    #[error("the model call does not match the exact controller-required tool call")]
    ControllerConstraintMismatch,
    #[error("post-discovery handoff requires '{expected}', not '{actual}'")]
    PostDiscoveryToolMismatch { expected: String, actual: String },
    #[error("successful discovery returned an invalid action-tool identity")]
    InvalidDiscoveryHandoff,
    #[error(transparent)]
    ToolCatalog(#[from] CatalogError),
    #[error(transparent)]
    Catalog(#[from] CumulativeToolCatalogError),
    #[error(transparent)]
    Discovery(#[from] DynamicCatalogEnvironmentError<CatalogError>),
}

pub fn semantic_tool_shortlist(
    catalog: &ToolCatalog,
    requested: &ToolSearchRequest,
    admitted: impl Fn(&ToolName) -> bool,
) -> Result<(u64, Vec<CumulativeSemanticToolCandidate>), CatalogError> {
    let mut request = requested.clone();
    request.max_results = 32;
    let preview = catalog.search_distinct_contracts(&request, &admitted)?;
    let candidates = preview
        .matches
        .into_iter()
        .filter(|matched| admitted(&matched.tool.descriptor.name))
        .take(16)
        .map(|matched| CumulativeSemanticToolCandidate {
            name: matched.tool.descriptor.name,
            title: matched.tool.descriptor.title.chars().take(128).collect(),
            summary: matched.tool.descriptor.summary.chars().take(384).collect(),
            effects: matched.tool.descriptor.effects,
            required_capabilities: matched
                .tool
                .descriptor
                .required_capabilities
                .iter()
                .take(4)
                .map(ToString::to_string)
                .collect(),
            lexical_relevance_score: matched.relevance_score,
        })
        .collect();
    Ok((preview.catalog_revision, candidates))
}

fn is_controller_tool(name: &str) -> bool {
    if crate::persistent_memory_tools::is_tool(name){return true}
    if name == crate::communication::TOOL { return true; }
    if name == crate::cumulative_research_notes::TOOL { return true; }
    if name == crate::cumulative_skills::TOOL { return true; }
    crate::cumulative_goal_control::is_goal_control(name)
        || name.starts_with("catalog.")
        || name.starts_with("plan.")
        || name == WORK_SELECT_TOOL
        || is_stage_issue_tool(name)
        || name == PROBLEMS_TOOL
        || name == CHECKLIST_TOOL
}

pub fn model_work_area_accepts(
    area: ModelWorkArea,
    capability: Option<&CumulativeToolCapabilityEntry>,
) -> bool {
    capability.is_some_and(|capability| {
        matches!(
            (area, capability.area),
            (ModelWorkArea::Inspect, CumulativeCapabilityArea::Inspect)
                | (ModelWorkArea::Code, CumulativeCapabilityArea::Code)
                | (ModelWorkArea::Run, CumulativeCapabilityArea::Run)
                | (ModelWorkArea::Research, CumulativeCapabilityArea::Research)
                | (ModelWorkArea::Browser, CumulativeCapabilityArea::Browser)
                | (ModelWorkArea::Git, CumulativeCapabilityArea::Git)
                | (ModelWorkArea::Docs, CumulativeCapabilityArea::Docs)
                | (ModelWorkArea::Secrets, CumulativeCapabilityArea::Secrets)
                | (
                    ModelWorkArea::Artifacts,
                    CumulativeCapabilityArea::Artifacts
                )
        )
    })
}

fn model_work_area_routes_action(
    area: ModelWorkArea,
    name: &ToolName,
    capability: Option<&CumulativeToolCapabilityEntry>,
) -> bool {
    model_work_area_accepts(area, capability)
        || area == ModelWorkArea::Git
            && matches!(name.as_str(), "artifact.download" | "artifact.import" | "process.run")
}

fn model_work_area_from_tag(value: &str) -> Option<ModelWorkArea> {
    Some(match value {
        "inspect" => ModelWorkArea::Inspect,
        "code" => ModelWorkArea::Code,
        "run" => ModelWorkArea::Run,
        "research" => ModelWorkArea::Research,
        "browser" => ModelWorkArea::Browser,
        "git" => ModelWorkArea::Git,
        "docs" => ModelWorkArea::Docs,
        "secrets" => ModelWorkArea::Secrets,
        "artifacts" => ModelWorkArea::Artifacts,
        _ => return None,
    })
}

fn outcome_mentions_tool(outcome: &str, name: &str) -> bool {
    outcome.split_ascii_whitespace().any(|part| {
        part.trim_matches(|character: char| {
            !character.is_ascii_alphanumeric() && !matches!(character, '.' | '_')
        }) == name
    })
}

fn routed_tool_names(tools: &[ToolName]) -> String {
    tools
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("' or '")
}

pub fn legacy_writer_name(name: &str) -> bool {
    name == "file.replace" || name.starts_with("draft.")
}

fn draft_tool_requires_open_draft(name: &str) -> bool {
    matches!(
        name,
        DRAFT_APPEND_TOOL
            | DRAFT_INSPECT_TOOL
            | DRAFT_REBASE_TOOL
            | DRAFT_COMMIT_TOOL
            | DRAFT_ABANDON_TOOL
    )
}

/// Keep ranking and activation evidence controller-side while showing the
/// model only one exact recommendation. A model that disagrees can issue a
/// new plain-language search; no deferred schema or exact catalog identity is
/// needed in its context.
fn project_single_recommendation_search_result(result: &mut Value) {
    if result["status"] != "passed" {
        return;
    }
    if let Some(matches) = result["result"]["matches"].as_array_mut() {
        matches.truncate(1);
    }
    result["deferred_tools"] = json!([]);
    result["effective_max_results"] = json!(1);
    result["instruction"] = json!(
        "Call the active best-matching tool now. If it does not fit the intended operation, call catalog.search again with a clearer plain-language description; the new best match replaces this recommendation and nothing is executed by searching."
    );
}

fn discovery_handoff(
    call: &ToolCallProposal,
    result: &Value,
) -> Result<Option<ToolName>, CumulativeToolSurfaceError> {
    if result["status"] != "passed" {
        return Ok(None);
    }
    let selected = match call.name.as_str() {
        CATALOG_SEARCH_TOOL => result["activated_tools"]
            .as_array()
            .and_then(|tools| tools.first())
            .or_else(|| {
                result["already_active_tools"]
                    .as_array()
                    .and_then(|tools| tools.first())
            }),
        CATALOG_LOAD_TOOL => Some(&result["loaded"]),
        _ => None,
    };
    selected
        .and_then(Value::as_str)
        .map(ToolName::parse)
        .transpose()
        .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)
}

#[path = "cumulative_tool_surface/repeat.rs"]
mod repeat;
