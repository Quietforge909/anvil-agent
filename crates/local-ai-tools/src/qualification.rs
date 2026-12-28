use crate::{
    CatalogError, QualificationState, ToolCatalog, ToolHealthState, ToolName, ToolRequest,
    ToolSearchRequest,
};
use local_ai_controller::{
    CodingCompletionVerification, CodingContextRoute, CodingHandoffNote,
    CodingPreCompletionCandidate, CodingQualificationEnvironment, CodingRepairProblemObservation,
    CodingSlicedAuditConfig, CodingSlicedAuditSource, CodingStaleToolRevision,
    CodingToolConcurrency, CodingVerifierStatus,
};
use local_ai_core::{
    IncompleteToolCall, Sha256Digest, ToolCallConstraint, ToolCallProposal, ToolDefinition,
};
use local_ai_memory::PlanToolFocus;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use thiserror::Error;

pub const CATALOG_SEARCH_TOOL: &str = "catalog.search";
pub const CATALOG_LOAD_TOOL: &str = "catalog.load";
pub const CATALOG_REQUEST_TOOL: &str = "catalog.request";
/// Maximum compact descriptors returned by one model-facing search.
pub const MAX_DYNAMIC_SEARCH_RESULTS: u16 = 8;
/// Maximum exact schemas automatically activated by one search.
pub const MAX_DYNAMIC_SEARCH_ACTIVATIONS: usize = 1;
/// Maximum non-control schemas exposed to one model request.
pub const MAX_DYNAMIC_ACTIVE_TOOLS: usize = 5;
/// Maximum serialized bytes across active non-control definitions.
pub const MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES: usize = 32 * 1024;
/// Maximum durable tool requests retained for one exact plan-node surface.
pub const MAX_DYNAMIC_RECORDED_TOOL_REQUESTS: usize = 256;
pub const DYNAMIC_CATALOG_STATE_VERSION: u16 = 1;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicCatalogPresentedToolState {
    pub name: ToolName,
    pub definition_sha256: Sha256Digest,
}

/// Minimal restart state for the model-facing catalog surface. Definitions are
/// deliberately not duplicated here: restore resolves them from the same
/// exact catalog revision and fails closed if that authority changed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicCatalogState {
    pub version: u16,
    pub catalog_revision: u64,
    pub active_plan_node_id: Option<String>,
    pub allow_additional_tool_requests: bool,
    pub presented_tools: Vec<DynamicCatalogPresentedToolState>,
    /// Active tool names in least-recently-activated to most-recent order.
    pub active_tools: Vec<ToolName>,
    pub requests: Vec<ToolRequest>,
}

/// Execution seam used by the provider-neutral real-model tool qualification.
///
/// The runtime owns the admitted catalog and the real tool executors. The
/// environment owns only model-facing discovery state and delegates every
/// loaded tool call with the exact catalog revision selected by the model.
pub trait QualificationToolRuntime {
    type Error: std::error::Error + Send + Sync + 'static;

    fn catalog(&self) -> &ToolCatalog;

    fn execute(
        &mut self,
        expected_catalog_revision: u64,
        name: &ToolName,
        arguments: &Value,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error>;

    /// Preserve the original call identity for transactional continuation.
    /// Runtimes that do not need it keep the argument-only contract.
    fn execute_call(
        &mut self,
        expected_catalog_revision: u64,
        name: &ToolName,
        call: &ToolCallProposal,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        self.execute(expected_catalog_revision, name, &call.arguments, cancelled)
    }

    fn recoverable_execution_failure(
        &self,
        _call: &ToolCallProposal,
        _error: &Self::Error,
    ) -> Option<Value> {
        None
    }

    fn recoverable_tool_problem_observation(
        &self,
        _call: &ToolCallProposal,
        _result: &Value,
    ) -> Option<CodingRepairProblemObservation> {
        None
    }

    fn verifier_status(&self) -> CodingVerifierStatus;

    /// Authoritative runtime state for a smaller model-facing continuation.
    /// Exact action observations remain retained by the runtime and controller.
    fn model_context_checkpoint(&self) -> Option<Value> {
        None
    }

    /// Optional bounded tactical-plan handoff derived from current controller
    /// facts. Dynamic catalog wrapping must not disconnect this state.
    fn model_handoff_note(&self) -> Option<CodingHandoffNote> {
        None
    }

    fn qualification_evidence_snapshot(&self) -> Option<Value> {
        None
    }

    fn sliced_pre_completion_config(&self) -> CodingSlicedAuditConfig {
        CodingSlicedAuditConfig::default()
    }

    fn model_progress_update(&self) -> Option<Value> {
        None
    }

    /// Normalized controller-owned failed-route signature for the universal
    /// non-progress circuit breaker. The default leaves detection disabled.
    fn non_progress_signature(&self) -> Option<Value> {
        None
    }

    /// Exact failed-verifier observation for the controller-owned causal
    /// repair budget. Dynamic catalog wrapping must not disconnect this state.
    fn repair_problem_observation(&self) -> Option<CodingRepairProblemObservation> {
        None
    }

    /// Exact bounded candidate for the consequential completion audit.
    fn pre_completion_candidate(&self) -> Option<CodingPreCompletionCandidate> {
        None
    }

    /// Exact optional before/after source projection for the controller's
    /// syntax-aware completion review.
    fn sliced_pre_completion_source(&self) -> Option<CodingSlicedAuditSource> {
        None
    }

    fn pre_completion_context_route(
        &self,
        _source: &CodingSlicedAuditSource,
    ) -> Option<CodingContextRoute> {
        None
    }

    /// Rerun the unchanged independent verifier after a no-issue audit.
    fn independently_verify_completion(
        &mut self,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<CodingCompletionVerification>, Self::Error> {
        Ok(None)
    }

    /// Optional evidence-derived focus for workflows whose current step has
    /// exactly one valid model-facing tool. All historically loaded contracts,
    /// discovery, and tool requests remain visible so transcript validation and
    /// exploratory workflows keep working. A different loaded tool is rejected
    /// before execution; runtimes with exploratory steps should leave this unset.
    fn required_model_tool(&self) -> Option<&str> {
        None
    }

    /// Whether an already loaded tool is admitted by the current
    /// evidence-derived workflow phase. Catalog search, load, and request
    /// controls remain available independently so a model can discover the
    /// next contract. Runtimes should use this only for phase boundaries; an
    /// exact single-tool step belongs in [`Self::required_model_tool`].
    fn model_tool_admitted(&self, _name: &ToolName) -> bool {
        true
    }

    /// Stable model-facing name for the current evidence-derived phase. This
    /// is included only when [`Self::model_tool_admitted`] rejects a call.
    fn model_active_step(&self) -> Option<&str> {
        None
    }

    /// Optional canonical arguments for an evidence-derived workflow step that
    /// has exactly one valid model-facing request. The environment rejects a
    /// mismatch before the runtime or external tool observes it. Leave this
    /// unset whenever multiple argument choices are valid.
    fn required_model_arguments(&self) -> Option<Value> {
        None
    }

    /// Compare a proposed call with canonical arguments for the current exact
    /// workflow step. Runtimes may normalize representation-only defaults by
    /// decoding typed requests, while preserving exact comparison for values
    /// whose bytes or spelling are meaningful.
    fn required_model_arguments_match(
        &self,
        _name: &ToolName,
        actual: &Value,
        required: &Value,
    ) -> bool {
        actual == required
    }

    fn tool_concurrency(&self, _name: &ToolName) -> CodingToolConcurrency {
        CodingToolConcurrency::Exclusive
    }

    /// Optional qualification-only fault seam called after a definition has
    /// been selected. A scenario can advance catalog identity here to prove
    /// stale-discovery recovery before execution.
    fn after_tool_loaded(
        &mut self,
        _catalog_revision: u64,
        _name: &ToolName,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Optional qualification-only fault seam called after a proposal names an
    /// active tool but before the current catalog revision is compared or any
    /// arguments are validated. This permits deterministic provider/catalog
    /// revision faults at the exact pending call boundary without exposing or
    /// executing model-supplied arguments.
    fn before_loaded_tool_revision_check(
        &mut self,
        _expected_catalog_revision: u64,
        _name: &ToolName,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn stale_definition_detected(
        &mut self,
        _expected_catalog_revision: u64,
        _name: &ToolName,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn tool_requested(&mut self, _request: &ToolRequest) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Prepare a complete, controller-bound proposal from one transient
    /// output-limited fragment without executing it. The default declines.
    fn prepare_output_limited_tool_call(
        &mut self,
        _expected_catalog_revision: u64,
        _name: &ToolName,
        _fragment: &IncompleteToolCall,
    ) -> Result<Option<ToolCallProposal>, Self::Error> {
        Ok(None)
    }
}

/// Dynamic model-facing tool surface backed by an exact [`ToolCatalog`].
pub struct DynamicCatalogEnvironment<R> {
    runtime: R,
    definitions: Vec<ToolDefinition>,
    /// Exact definitions learned through catalog search/load in this
    /// conversation. They remain internal after eviction so a stale model call
    /// can be rejected recoverably without exposing the schema on every turn.
    presented: BTreeMap<ToolName, ToolDefinition>,
    /// Exact catalog revision at which each presented definition was obtained.
    /// A catalog-wide revision advance therefore forces rediscovery even when
    /// a historically presented definition happens to look unchanged.
    presented_revisions: BTreeMap<ToolName, u64>,
    /// Currently active exact catalog revisions only.
    loaded: BTreeMap<ToolName, u64>,
    activation_order: VecDeque<ToolName>,
    requests: Vec<ToolRequest>,
    /// Exact durable plan node whose compact initial surface was loaded.
    /// `None` preserves the legacy/exploratory qualification behavior.
    active_plan_node_id: Option<String>,
    allow_additional_tool_requests: bool,
    evidence_required_schema_activation_count: u64,
    last_evidence_required_schema_activation: Option<Value>,
}

struct ActivationOutcome {
    activated: bool,
    evicted: Vec<ToolName>,
    definition_bytes: usize,
}

impl<R> DynamicCatalogEnvironment<R>
where
    R: QualificationToolRuntime,
{
    pub fn new(runtime: R) -> Self {
        let mut environment = Self {
            runtime,
            definitions: Vec::new(),
            presented: BTreeMap::new(),
            presented_revisions: BTreeMap::new(),
            loaded: BTreeMap::new(),
            activation_order: VecDeque::new(),
            requests: Vec::new(),
            active_plan_node_id: None,
            allow_additional_tool_requests: true,
            evidence_required_schema_activation_count: 0,
            last_evidence_required_schema_activation: None,
        };
        environment.rebuild_definitions();
        environment
    }

    /// Build the dynamic surface from one exact durable plan-node contract.
    ///
    /// The contract recommends schemas only. It neither grants capabilities
    /// nor bypasses the exact action-attempt pin immediately before execution.
    /// Missing, unhealthy, unqualified, phase-inadmissible, oversized, stale,
    /// or duplicate preferred tools fail closed.
    pub fn new_with_plan_tool_focus(
        runtime: R,
        active_plan_node_id: &str,
        focus: &PlanToolFocus,
    ) -> Result<Self, DynamicCatalogEnvironmentError<R::Error>> {
        validate_plan_tool_focus(active_plan_node_id, focus)
            .map_err(DynamicCatalogEnvironmentError::PlanToolFocus)?;
        let mut environment = Self {
            runtime,
            definitions: Vec::new(),
            presented: BTreeMap::new(),
            presented_revisions: BTreeMap::new(),
            loaded: BTreeMap::new(),
            activation_order: VecDeque::new(),
            requests: Vec::new(),
            active_plan_node_id: Some(active_plan_node_id.to_owned()),
            allow_additional_tool_requests: focus.allow_additional_tool_requests,
            evidence_required_schema_activation_count: 0,
            last_evidence_required_schema_activation: None,
        };
        let revision = environment.runtime.catalog().revision();
        for preferred in &focus.preferred_tools {
            let name = ToolName::parse(preferred.clone())?;
            if environment.loaded.contains_key(&name) {
                return Err(DynamicCatalogEnvironmentError::PlanToolFocus(format!(
                    "duplicate preferred tool '{name}'"
                )));
            }
            let registration = environment
                .runtime
                .catalog()
                .registrations()
                .into_iter()
                .find(|registration| registration.descriptor.name == name)
                .ok_or_else(|| {
                    DynamicCatalogEnvironmentError::PlanToolFocus(format!(
                        "preferred tool '{name}' is absent"
                    ))
                })?;
            if registration.descriptor.qualification != QualificationState::Qualified {
                return Err(DynamicCatalogEnvironmentError::PlanToolFocus(format!(
                    "preferred tool '{name}' is not qualified"
                )));
            }
            if registration.descriptor.health.state != ToolHealthState::Available {
                return Err(DynamicCatalogEnvironmentError::PlanToolFocus(format!(
                    "preferred tool '{name}' is not available"
                )));
            }
            if !environment.runtime.model_tool_admitted(&name) {
                return Err(DynamicCatalogEnvironmentError::PlanToolFocus(format!(
                    "preferred tool '{name}' is outside the active workflow phase"
                )));
            }
            let definition = environment
                .runtime
                .catalog()
                .tool_definition(revision, &name)
                .map_err(|error| {
                    DynamicCatalogEnvironmentError::PlanToolFocus(error.to_string())
                })?;
            let outcome = environment.activate(name.clone(), definition, revision)?;
            if !outcome.activated {
                return Err(DynamicCatalogEnvironmentError::PlanToolFocus(format!(
                    "preferred tool '{name}' exceeds the bounded active surface"
                )));
            }
            if environment.runtime.catalog().revision() != revision {
                environment.deactivate(&name);
                return Err(DynamicCatalogEnvironmentError::PlanToolFocus(format!(
                    "preferred tool '{name}' became stale during activation"
                )));
            }
        }
        environment.rebuild_definitions();
        Ok(environment)
    }

    /// Restore one exact plan-scoped surface after process restart. Only names,
    /// ordering and requests are durable; schemas are re-resolved from the live
    /// catalog so stale or altered authority cannot be replayed.
    pub fn restore_with_plan_tool_focus(
        runtime: R,
        active_plan_node_id: &str,
        focus: &PlanToolFocus,
        state: &DynamicCatalogState,
    ) -> Result<Self, DynamicCatalogEnvironmentError<R::Error>> {
        validate_plan_tool_focus(active_plan_node_id, focus)
            .map_err(DynamicCatalogEnvironmentError::PlanToolFocus)?;
        if state.version != DYNAMIC_CATALOG_STATE_VERSION {
            return Err(DynamicCatalogEnvironmentError::State(
                "unsupported dynamic catalog state version".into(),
            ));
        }
        if state.active_plan_node_id.as_deref() != Some(active_plan_node_id)
            || state.allow_additional_tool_requests != focus.allow_additional_tool_requests
        {
            return Err(DynamicCatalogEnvironmentError::State(
                "dynamic catalog state does not match the active plan-node contract".into(),
            ));
        }
        if state.catalog_revision != runtime.catalog().revision() {
            return Err(DynamicCatalogEnvironmentError::State(
                "dynamic catalog state references a different catalog revision".into(),
            ));
        }
        if state.requests.len() > MAX_DYNAMIC_RECORDED_TOOL_REQUESTS
            || state.presented_tools.len() > runtime.catalog().registrations().len()
            || state.active_tools.len() > MAX_DYNAMIC_ACTIVE_TOOLS
        {
            return Err(DynamicCatalogEnvironmentError::State(
                "dynamic catalog state exceeds its bounded surface".into(),
            ));
        }

        let mut environment = Self {
            runtime,
            definitions: Vec::new(),
            presented: BTreeMap::new(),
            presented_revisions: BTreeMap::new(),
            loaded: BTreeMap::new(),
            activation_order: VecDeque::new(),
            requests: Vec::new(),
            active_plan_node_id: Some(active_plan_node_id.to_owned()),
            allow_additional_tool_requests: focus.allow_additional_tool_requests,
            evidence_required_schema_activation_count: 0,
            last_evidence_required_schema_activation: None,
        };
        environment.restore_presented_tools(state)?;
        environment.restore_active_tools(state)?;
        if environment.active_definition_bytes() > MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES {
            return Err(DynamicCatalogEnvironmentError::State(
                "restored definitions exceed the active definition byte limit".into(),
            ));
        }
        for request in &state.requests {
            request.validate()?;
            if request.plan_node_id.as_deref() != Some(active_plan_node_id) {
                return Err(DynamicCatalogEnvironmentError::State(
                    "restored tool request is outside the active plan node".into(),
                ));
            }
        }
        environment.requests.clone_from(&state.requests);
        environment.rebuild_definitions();
        Ok(environment)
    }

    fn restore_presented_tools(
        &mut self,
        state: &DynamicCatalogState,
    ) -> Result<(), DynamicCatalogEnvironmentError<R::Error>> {
        for presented in &state.presented_tools {
            let name = &presented.name;
            if self.presented.contains_key(name) {
                return Err(DynamicCatalogEnvironmentError::State(format!(
                    "duplicate presented tool '{name}'"
                )));
            }
            let registration = self
                .runtime
                .catalog()
                .registrations()
                .into_iter()
                .find(|registration| registration.descriptor.name == *name)
                .ok_or_else(|| {
                    DynamicCatalogEnvironmentError::State(format!(
                        "presented tool '{name}' is absent"
                    ))
                })?;
            if registration.descriptor.qualification != QualificationState::Qualified
                || registration.descriptor.health.state != ToolHealthState::Available
            {
                return Err(DynamicCatalogEnvironmentError::State(format!(
                    "presented tool '{name}' is no longer qualified and available"
                )));
            }
            let definition = self
                .runtime
                .catalog()
                .tool_definition(state.catalog_revision, name)
                .map_err(|error| DynamicCatalogEnvironmentError::State(error.to_string()))?;
            let definition_sha256 = Sha256Digest::hash(&serde_json::to_vec(&definition)?);
            if definition_sha256 != presented.definition_sha256 {
                return Err(DynamicCatalogEnvironmentError::State(format!(
                    "presented tool '{name}' definition changed"
                )));
            }
            self.presented.insert(name.clone(), definition);
            self.presented_revisions
                .insert(name.clone(), state.catalog_revision);
        }
        Ok(())
    }

    fn restore_active_tools(
        &mut self,
        state: &DynamicCatalogState,
    ) -> Result<(), DynamicCatalogEnvironmentError<R::Error>> {
        for name in &state.active_tools {
            if self.loaded.contains_key(name)
                || !self.presented.contains_key(name)
                || !self.runtime.model_tool_admitted(name)
            {
                return Err(DynamicCatalogEnvironmentError::State(format!(
                    "active tool '{name}' is duplicate, unpresented, or phase-inadmissible"
                )));
            }
            self.loaded.insert(name.clone(), state.catalog_revision);
            self.activation_order.push_back(name.clone());
        }
        Ok(())
    }

    #[must_use]
    pub const fn runtime(&self) -> &R {
        &self.runtime
    }

    #[must_use]
    pub fn runtime_mut(&mut self) -> &mut R {
        &mut self.runtime
    }

    #[must_use]
    pub fn recorded_requests(&self) -> &[ToolRequest] {
        &self.requests
    }

    #[must_use]
    pub fn state(&self) -> DynamicCatalogState {
        DynamicCatalogState {
            version: DYNAMIC_CATALOG_STATE_VERSION,
            catalog_revision: self.runtime.catalog().revision(),
            active_plan_node_id: self.active_plan_node_id.clone(),
            allow_additional_tool_requests: self.allow_additional_tool_requests,
            presented_tools: self
                .presented
                .iter()
                .map(|(name, definition)| DynamicCatalogPresentedToolState {
                    name: name.clone(),
                    definition_sha256: Sha256Digest::hash(
                        &serde_json::to_vec(definition)
                            .expect("validated tool definition must serialize"),
                    ),
                })
                .collect(),
            active_tools: self.activation_order.iter().cloned().collect(),
            requests: self.requests.clone(),
        }
    }

    /// Historical names remain valid transcript references after a schema is
    /// evicted. They do not make an inactive tool executable.
    #[must_use]
    pub fn presented_tool_names(&self) -> Vec<String> {
        self.presented.keys().map(ToString::to_string).collect()
    }

    /// Whether discovery has retained at least one exact schema that is not
    /// currently active. A caller can safely expose `catalog.load` as an
    /// alternate next action only while this remains true.
    #[must_use]
    pub fn has_inactive_presented_tools(&self) -> bool {
        self.presented
            .keys()
            .any(|name| !self.loaded.contains_key(name))
    }

    /// Recheck loaded contracts after the owning runtime observes its catalog
    /// again. Preserve matching contracts and evict changed or unavailable ones
    /// before another model request or action can use them.
    pub fn refresh_catalog(&mut self) -> Vec<ToolName> {
        let stale: Vec<_> = self
            .loaded
            .iter()
            .filter(|(name, revision)| {
                self.runtime
                    .catalog()
                    .tool_definition(**revision, name)
                    .map_or(true, |definition| {
                        self.presented.get(*name) != Some(&definition)
                    })
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in &stale {
            self.deactivate(name);
        }
        self.rebuild_definitions();
        stale
    }

    /// Deactivate schemas that were valid in a retained historical phase but
    /// are not admitted by the runtime's current model-facing phase. Keep the
    /// presented definitions as transcript history; only executable authority
    /// and active-schema ordering are removed.
    pub fn deactivate_model_inadmissible_tools(&mut self) -> Vec<ToolName> {
        let inadmissible = self
            .loaded
            .keys()
            .filter(|name| !self.runtime.model_tool_admitted(name))
            .cloned()
            .collect::<Vec<_>>();
        for name in &inadmissible {
            self.deactivate(name);
        }
        self.rebuild_definitions();
        inadmissible
    }

    #[must_use]
    pub fn active_plan_node_id(&self) -> Option<&str> {
        self.active_plan_node_id.as_deref()
    }

    #[must_use]
    pub const fn allows_additional_tool_requests(&self) -> bool {
        self.allow_additional_tool_requests
    }

    /// Number of inactive schemas reactivated from current controller
    /// evidence without widening the bounded catalog surface.
    #[must_use]
    pub const fn evidence_required_schema_activation_count(&self) -> u64 {
        self.evidence_required_schema_activation_count
    }

    /// Last hash-bound automatic activation, if one occurred.
    #[must_use]
    pub fn last_evidence_required_schema_activation(&self) -> Option<&Value> {
        self.last_evidence_required_schema_activation.as_ref()
    }

    /// Hash-bound automatic activation only when it still describes the
    /// controller's exact current next-tool evidence. Historical activation
    /// evidence remains available through
    /// [`Self::last_evidence_required_schema_activation`], but it must not be
    /// presented beside a later workflow step as though it were current.
    #[must_use]
    pub fn current_evidence_required_schema_activation(&self) -> Option<&Value> {
        let activation = self.last_evidence_required_schema_activation.as_ref()?;
        let required_tool = self.runtime.required_model_tool()?;
        let current_revision = self.runtime.catalog().revision();
        let current_arguments = self.runtime.required_model_arguments();
        (activation["tool"].as_str() == Some(required_tool)
            && activation["catalog_revision"].as_u64() == Some(current_revision)
            && activation["required_arguments"] == current_arguments.unwrap_or(Value::Null))
        .then_some(activation)
    }

    fn search(
        &mut self,
        arguments: &Value,
    ) -> Result<Value, DynamicCatalogEnvironmentError<R::Error>> {
        let requested: ToolSearchRequest = serde_json::from_value(arguments.clone())?;
        let mut request = requested.clone();
        let effective_max_results = request.max_results.min(MAX_DYNAMIC_SEARCH_RESULTS);
        // Search the bounded catalog window before phase filtering so an
        // inadmissible lexical hit cannot hide a later admissible result.
        request.max_results = 32;
        match self.runtime.catalog().search(&request) {
            Ok(mut result) => {
                result.matches.retain(|matched| {
                    self.runtime
                        .model_tool_admitted(&matched.tool.descriptor.name)
                });
                result.matches.truncate(usize::from(effective_max_results));
                if result.matches.is_empty() && !request.required_capabilities.is_empty() {
                    let mut query_only = request.clone();
                    query_only.required_capabilities.clear();
                    let suggestions = self.runtime.catalog().search(&query_only);
                    match suggestions {
                        Ok(mut suggestions) => {
                            suggestions.matches.retain(|matched| {
                                self.runtime
                                    .model_tool_admitted(&matched.tool.descriptor.name)
                            });
                            suggestions
                                .matches
                                .truncate(usize::from(effective_max_results));
                            Ok(json!({
                                "status": "failed",
                                "error_code": "no_exact_capability_match",
                                "recoverable": true,
                                "message": "required_capabilities are exact optional policy identifiers, not guessed keywords; retry the same query with [] unless an exact declared capability is required",
                                "result": result,
                                "query_only_candidates": suggestions.matches,
                                "requested_max_results": requested.max_results,
                                "effective_max_results": effective_max_results,
                            }))
                        }
                        Err(error) => Ok(catalog_failure(&error)),
                    }
                } else {
                    let revision = result.catalog_revision;
                    let mut selected = Vec::with_capacity(result.matches.len());
                    for matched in &result.matches {
                        let name = matched.tool.descriptor.name.clone();
                        let definition =
                            match self.runtime.catalog().tool_definition(revision, &name) {
                                Ok(definition) => definition,
                                Err(error) => return Ok(catalog_failure(&error)),
                            };
                        selected.push((name, definition));
                    }
                    let mut activated_tools = Vec::new();
                    let mut already_active_tools = Vec::new();
                    let mut evicted_tools = Vec::new();
                    let mut deferred_tools = Vec::new();
                    for (index, (name, definition)) in selected.into_iter().enumerate() {
                        if index >= MAX_DYNAMIC_SEARCH_ACTIVATIONS {
                            self.remember_if_inactive(name.clone(), definition, revision);
                            deferred_tools.push(name);
                            continue;
                        }
                        // Searching for the top result again is not a new
                        // activation. Preserve its exact current schema and
                        // tell the model to call it instead of presenting the
                        // same search as useful progress.
                        if self.loaded.get(&name).copied() == Some(revision) {
                            already_active_tools.push(name);
                            continue;
                        }
                        let outcome = self.activate(name.clone(), definition.clone(), revision)?;
                        if outcome.activated {
                            activated_tools.push(name);
                            evicted_tools.extend(outcome.evicted);
                        } else {
                            self.remember_if_inactive(name.clone(), definition, revision);
                            deferred_tools.push(name);
                        }
                    }
                    self.rebuild_definitions();
                    Ok(json!({
                        "status": "passed",
                        "result": result,
                        "activated_tools": activated_tools,
                        "already_active_tools": already_active_tools,
                        "deferred_tools": deferred_tools,
                        "evicted_tools": evicted_tools,
                        "requested_max_results": requested.max_results,
                        "effective_max_results": effective_max_results,
                        "automatic_activation_limit": MAX_DYNAMIC_SEARCH_ACTIVATIONS,
                        "active_tool_limit": MAX_DYNAMIC_ACTIVE_TOOLS,
                        "active_definition_byte_limit": MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES,
                        "active_definition_bytes": self.active_definition_bytes(),
                        "effective_next_turn": !activated_tools.is_empty(),
                        "instruction": if !deferred_tools.is_empty() {
                            Some("Call the best-matching active tool now, or call catalog.load with one exact deferred_tools name when that result better fits the next action; catalog revision binding is controller-owned, so do not copy catalog_revision. If a later observation shows a state or precondition mismatch, search again and include the failed tool plus that mismatch in the new query.")
                        } else if activated_tools.is_empty() && !already_active_tools.is_empty() {
                            Some("The best-matching tool schema is already active. Call that tool now. If a later observation shows a state or precondition mismatch, search again and include the failed tool plus that mismatch in the new query.")
                        } else {
                            None
                        }
                    }))
                }
            }
            Err(error) => Ok(catalog_failure(&error)),
        }
    }

    fn load(
        &mut self,
        arguments: &Value,
    ) -> Result<Value, DynamicCatalogEnvironmentError<R::Error>> {
        let request: LoadRequest = serde_json::from_value(arguments.clone())?;
        let name = ToolName::parse(request.name)?;
        // Catalog identity is controller state, not model-authored work. A
        // retained model turn may legitimately carry a revision observed
        // before the controller activated the top search match. Resolve the
        // requested name against the live catalog instead of turning that
        // harmless handoff race into a correction loop. The loaded definition
        // remains pinned to this exact live revision and the ordinary stale
        // definition check still fails closed if the catalog changes later.
        let catalog_revision = self.runtime.catalog().revision();
        if !self.runtime.model_tool_admitted(&name) {
            return Ok(json!({
                "status": "failed",
                "error_code": "workflow_phase_mismatch",
                "message": "the active plan step does not admit this tool for discovery or execution",
                "recoverable": true,
                "active_step": self.runtime.model_active_step(),
                "rejected_tool": name,
                "effective_next_turn": false,
            }));
        }
        let definition = match self
            .runtime
            .catalog()
            .tool_definition(catalog_revision, &name)
        {
            Ok(definition) => definition,
            Err(error) => return Ok(catalog_failure(&error)),
        };
        let outcome = self.activate(name.clone(), definition.clone(), catalog_revision)?;
        if !outcome.activated {
            self.remember_if_inactive(name.clone(), definition, catalog_revision);
        }
        self.rebuild_definitions();
        if !outcome.activated {
            return Ok(json!({
                "status": "failed",
                "error_code": "active_tool_surface_limit",
                "recoverable": true,
                "message": "the exact schema cannot fit beside the current evidence-required tool in the bounded active surface; complete the required step or choose a smaller compatible contract",
                "tool": name,
                "catalog_revision": catalog_revision,
                "requested_catalog_revision": request.catalog_revision,
                "definition_bytes": outcome.definition_bytes,
                "active_tool_limit": MAX_DYNAMIC_ACTIVE_TOOLS,
                "active_definition_byte_limit": MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES,
                "active_definition_bytes": self.active_definition_bytes(),
                "effective_next_turn": false
            }));
        }
        Ok(json!({
            "status": "passed",
            "loaded": name,
            "catalog_revision": catalog_revision,
            "requested_catalog_revision": request.catalog_revision,
            "catalog_revision_normalized": request.catalog_revision
                .is_some_and(|requested| requested != catalog_revision),
            "evicted_tools": outcome.evicted,
            "active_tool_limit": MAX_DYNAMIC_ACTIVE_TOOLS,
            "active_definition_byte_limit": MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES,
            "active_definition_bytes": self.active_definition_bytes(),
            "effective_next_turn": true
        }))
    }

    fn activate(
        &mut self,
        name: ToolName,
        definition: ToolDefinition,
        revision: u64,
    ) -> Result<ActivationOutcome, DynamicCatalogEnvironmentError<R::Error>> {
        let definition_bytes = serialized_definition_bytes(&definition);
        if definition_bytes > MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES {
            return Ok(ActivationOutcome {
                activated: false,
                evicted: Vec::new(),
                definition_bytes,
            });
        }

        let required = self.runtime.required_model_tool();
        let mut count = self.loaded.len() - usize::from(self.loaded.contains_key(&name));
        let mut bytes = self.active_definition_bytes_excluding(&name);
        let mut evicted: Vec<ToolName> = Vec::new();
        while count + 1 > MAX_DYNAMIC_ACTIVE_TOOLS
            || bytes.saturating_add(definition_bytes) > MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES
        {
            let Some(candidate) = self.activation_order.iter().find(|candidate| {
                *candidate != &name
                    && required.is_none_or(|required| candidate.as_str() != required)
                    && !evicted.contains(candidate)
            }) else {
                return Ok(ActivationOutcome {
                    activated: false,
                    evicted: Vec::new(),
                    definition_bytes,
                });
            };
            let candidate = (*candidate).clone();
            count = count.saturating_sub(1);
            bytes = bytes.saturating_sub(self.definition_bytes(&candidate));
            evicted.push(candidate);
        }

        self.runtime
            .after_tool_loaded(revision, &name)
            .map_err(DynamicCatalogEnvironmentError::Runtime)?;
        self.deactivate(&name);
        for evicted_name in &evicted {
            self.deactivate(evicted_name);
        }
        self.presented.insert(name.clone(), definition);
        self.presented_revisions.insert(name.clone(), revision);
        self.loaded.insert(name.clone(), revision);
        self.activation_order.push_back(name);
        Ok(ActivationOutcome {
            activated: true,
            evicted,
            definition_bytes,
        })
    }

    fn deactivate(&mut self, name: &ToolName) {
        self.loaded.remove(name);
        self.activation_order.retain(|active| active != name);
    }

    fn remember_if_inactive(&mut self, name: ToolName, definition: ToolDefinition, revision: u64) {
        if !self.loaded.contains_key(&name) {
            self.presented.insert(name.clone(), definition);
            self.presented_revisions.insert(name, revision);
        }
    }

    /// Reactivate one exact schema only when the controller's settled runtime
    /// evidence identifies the sole next tool and the model has already been
    /// shown that schema at the current catalog revision. Canonical arguments
    /// remain optional: re-exposing a discovered read-only contract is not an
    /// execution, while constraining arguments still requires exact controller
    /// evidence. This repairs bounded-surface eviction without treating model
    /// narration as evidence or exposing an undiscovered tool.
    fn activate_evidence_required_schema(
        &mut self,
    ) -> Result<(), DynamicCatalogEnvironmentError<R::Error>> {
        let Some(required_name) = self.runtime.required_model_tool().map(str::to_owned) else {
            return Ok(());
        };
        let required_arguments = self.runtime.required_model_arguments();
        let name = ToolName::parse(required_name)?;
        if self.loaded.contains_key(&name) {
            return Ok(());
        }
        let revision = self.runtime.catalog().revision();
        if self.presented_revisions.get(&name).copied() != Some(revision) {
            return Ok(());
        }
        let Some(definition) = self.presented.get(&name).cloned() else {
            return Ok(());
        };
        let definition_json = serde_json::to_vec(&definition)?;
        let arguments_json = required_arguments
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()?;
        let outcome = self.activate(name.clone(), definition, revision)?;
        if !outcome.activated {
            return Ok(());
        }

        // A qualification hook may deliberately advance either the catalog or
        // workflow at this boundary. Never expose a schema whose evidence
        // ceased to be exact while it was being activated.
        let evidence_unchanged = self.runtime.catalog().revision() == revision
            && self.runtime.required_model_tool() == Some(name.as_str())
            && self.runtime.required_model_arguments() == required_arguments;
        if !evidence_unchanged {
            self.deactivate(&name);
            return Ok(());
        }

        self.evidence_required_schema_activation_count = self
            .evidence_required_schema_activation_count
            .saturating_add(1);
        self.last_evidence_required_schema_activation = Some(json!({
            "reason": "controller_evidence_exact_next_tool",
            "tool": name,
            "catalog_revision": revision,
            "definition_sha256": Sha256Digest::hash(&definition_json),
            "arguments_bound": required_arguments.is_some(),
            "canonical_arguments_sha256": arguments_json.as_ref().map(|bytes| Sha256Digest::hash(bytes)),
            "required_arguments": required_arguments,
            "definition_bytes": outcome.definition_bytes,
            "evicted_tools": outcome.evicted,
            "active_tool_limit": MAX_DYNAMIC_ACTIVE_TOOLS,
            "active_definition_byte_limit": MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES,
            "active_definition_bytes": self.active_definition_bytes(),
        }));
        Ok(())
    }

    fn definition_bytes(&self, name: &ToolName) -> usize {
        self.presented
            .get(name)
            .map_or(0, serialized_definition_bytes)
    }

    fn active_definition_bytes_excluding(&self, excluded: &ToolName) -> usize {
        self.loaded
            .keys()
            .filter(|name| *name != excluded)
            .fold(0_usize, |total, name| {
                total.saturating_add(self.definition_bytes(name))
            })
    }

    fn active_definition_bytes(&self) -> usize {
        self.loaded.keys().fold(0_usize, |total, name| {
            total.saturating_add(self.definition_bytes(name))
        })
    }

    fn request_tool(
        &mut self,
        arguments: &Value,
    ) -> Result<Value, DynamicCatalogEnvironmentError<R::Error>> {
        let request: ToolRequest = serde_json::from_value(arguments.clone())?;
        request.validate()?;
        if !self.allow_additional_tool_requests {
            return Ok(json!({
                "status": "failed",
                "error_code": "additional_tool_request_not_allowed",
                "message": "this exact plan-node revision does not permit an additional tool request; materially revise the plan instead",
                "recoverable": true,
                "active_plan_node_id": self.active_plan_node_id,
                "effective_next_turn": false,
            }));
        }
        if let Some(active_plan_node_id) = self.active_plan_node_id.as_deref()
            && request.plan_node_id.as_deref() != Some(active_plan_node_id)
        {
            return Ok(json!({
                "status": "failed",
                "error_code": "plan_node_scope_mismatch",
                "message": "the tool request is not bound to the active durable plan node",
                "recoverable": true,
                "active_plan_node_id": active_plan_node_id,
                "requested_plan_node_id": request.plan_node_id,
                "effective_next_turn": false,
            }));
        }
        if self.requests.len() >= MAX_DYNAMIC_RECORDED_TOOL_REQUESTS {
            return Ok(json!({
                "status": "failed",
                "error_code": "tool_request_limit",
                "message": "the bounded tool-request ledger for this plan node is full; revise or advance the plan before requesting another tool",
                "recoverable": true,
                "active_plan_node_id": self.active_plan_node_id,
                "maximum_requests": MAX_DYNAMIC_RECORDED_TOOL_REQUESTS,
                "effective_next_turn": false,
            }));
        }
        self.runtime
            .tool_requested(&request)
            .map_err(DynamicCatalogEnvironmentError::Runtime)?;
        self.requests.push(request);
        Ok(json!({
            "status": "recorded",
            "request_index": self.requests.len() - 1,
            "effective_next_turn": false
        }))
    }

    fn execute_loaded(
        &mut self,
        call: &ToolCallProposal,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, DynamicCatalogEnvironmentError<R::Error>> {
        let name = ToolName::parse(call.name.clone())?;
        if let Some(required) = self.runtime.required_model_tool()
            && name.as_str() != required
        {
            return Ok(json!({
                "status": "failed",
                "error_code": "workflow_step_mismatch",
                "message": "the controller's settled evidence identifies a different tool for the current workflow step",
                "recoverable": true,
                "required_tool": required
            }));
        }
        if !self.runtime.model_tool_admitted(&name) {
            return Ok(json!({
                "status": "failed",
                "error_code": "workflow_phase_mismatch",
                "message": "the controller's settled evidence does not admit this tool in the current workflow phase; nothing was executed",
                "recoverable": true,
                "active_step": self.runtime.model_active_step(),
                "rejected_tool": name,
            }));
        }
        if let Some(required_arguments) = self.runtime.required_model_arguments()
            && !self.runtime.required_model_arguments_match(
                &name,
                &call.arguments,
                &required_arguments,
            )
        {
            return Ok(json!({
                "status": "failed",
                "error_code": "workflow_arguments_mismatch",
                "message": "the controller's settled evidence identifies different exact arguments for the current workflow step; nothing was executed",
                "recoverable": true,
                "required_tool": name,
                "required_arguments": required_arguments
            }));
        }
        let Some(expected_revision) = self.loaded.get(&name).copied() else {
            return Ok(json!({
                "status": "failed",
                "error_code": "tool_not_loaded",
                "message": "this historically declared tool has no active exact catalog revision; search and load it again",
                "recoverable": true
            }));
        };
        if let Err(error) = self
            .runtime
            .catalog()
            .tool_definition(expected_revision, &name)
        {
            self.runtime
                .stale_definition_detected(expected_revision, &name)
                .map_err(DynamicCatalogEnvironmentError::Runtime)?;
            self.deactivate(&name);
            self.rebuild_definitions();
            return Ok(catalog_failure(&error));
        }
        let result = self
            .runtime
            .execute_call(expected_revision, &name, call, cancelled)
            .map_err(DynamicCatalogEnvironmentError::Runtime)?;
        self.activate_evidence_required_schema()?;
        self.rebuild_definitions();
        Ok(result)
    }

    fn rebuild_definitions(&mut self) {
        // Independent controller evidence, not model narration, owns this
        // terminal transition. Once the verifier has passed there is no
        // remaining tool authority to grant: an empty surface permits only
        // the final model response and prevents repeated discovery or stale
        // mutations after the workflow is already complete.
        if self.runtime.verifier_status() == CodingVerifierStatus::Passed {
            self.definitions.clear();
            return;
        }
        let mut definitions = catalog_control_definitions(self.allow_additional_tool_requests);
        let required = self.runtime.required_model_tool().map(str::to_owned);
        if let Some(required) = required.as_deref()
            && let Some((name, definition)) = self
                .presented
                .iter()
                .find(|(name, _)| name.as_str() == required && self.loaded.contains_key(*name))
        {
            debug_assert!(self.loaded.contains_key(name));
            definitions.push(definition.clone());
        }
        if required.is_none() {
            definitions.extend(self.activation_order.iter().filter_map(|name| {
                self.runtime
                    .model_tool_admitted(name)
                    .then(|| self.presented.get(name).cloned())
                    .flatten()
            }));
        }
        self.definitions = definitions;
    }
}

fn serialized_definition_bytes(definition: &ToolDefinition) -> usize {
    serde_json::to_vec(definition).map_or(usize::MAX, |bytes| bytes.len())
}

impl<R> CodingQualificationEnvironment for DynamicCatalogEnvironment<R>
where
    R: QualificationToolRuntime,
{
    type Error = DynamicCatalogEnvironmentError<R::Error>;

    fn tool_definitions(&self) -> &[ToolDefinition] {
        &self.definitions
    }

    fn is_known_inactive_tool(&self, name: &str) -> bool {
        ToolName::parse(name.to_owned()).ok().is_some_and(|name| {
            self.presented.contains_key(&name) && !self.loaded.contains_key(&name)
        })
    }

    fn stale_tool_revision(
        &mut self,
        name: &str,
    ) -> Result<Option<CodingStaleToolRevision>, Self::Error> {
        let Ok(name) = ToolName::parse(name.to_owned()) else {
            return Ok(None);
        };
        let Some(expected_revision) = self.loaded.get(&name).copied() else {
            return Ok(None);
        };
        self.runtime
            .before_loaded_tool_revision_check(expected_revision, &name)
            .map_err(DynamicCatalogEnvironmentError::Runtime)?;
        let current_revision = self.runtime.catalog().revision();
        if expected_revision == current_revision {
            return Ok(None);
        }
        self.runtime
            .stale_definition_detected(expected_revision, &name)
            .map_err(DynamicCatalogEnvironmentError::Runtime)?;
        self.deactivate(&name);
        self.rebuild_definitions();
        Ok(Some(CodingStaleToolRevision {
            expected_revision,
            current_revision,
        }))
    }

    fn tool_concurrency(&self, call: &ToolCallProposal) -> CodingToolConcurrency {
        if call.name == CATALOG_SEARCH_TOOL {
            return CodingToolConcurrency::ParallelReadOnly;
        }
        ToolName::parse(call.name.clone()).map_or(CodingToolConcurrency::Exclusive, |name| {
            self.runtime.tool_concurrency(&name)
        })
    }

    fn execute(
        &mut self,
        call: &ToolCallProposal,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        match call.name.as_str() {
            CATALOG_SEARCH_TOOL => self.search(&call.arguments),
            CATALOG_LOAD_TOOL => self.load(&call.arguments),
            CATALOG_REQUEST_TOOL => self.request_tool(&call.arguments),
            _ => self.execute_loaded(call, cancelled),
        }
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.runtime.verifier_status()
    }

    fn recoverable_execution_failure(
        &self,
        call: &ToolCallProposal,
        error: &Self::Error,
    ) -> Option<Value> {
        match error {
            DynamicCatalogEnvironmentError::Runtime(error) => {
                self.runtime.recoverable_execution_failure(call, error)
            }
            _ => None,
        }
    }

    fn recoverable_tool_problem_observation(
        &self,
        call: &ToolCallProposal,
        result: &Value,
    ) -> Option<CodingRepairProblemObservation> {
        self.runtime
            .recoverable_tool_problem_observation(call, result)
    }

    fn model_context_checkpoint(&self) -> Option<Value> {
        let runtime = self.runtime.model_context_checkpoint()?;
        Some(json!({
            "kind": "dynamic_tool_runtime_checkpoint_v2",
            "catalog_revision": self.runtime.catalog().revision(),
            "loaded_tools": self.loaded,
            "active_plan_node_id": self.active_plan_node_id,
            "allow_additional_tool_requests": self.allow_additional_tool_requests,
            "recorded_tool_requests": self.requests,
            "known_tool_count": self.presented.len(),
            "active_tool_limit": MAX_DYNAMIC_ACTIVE_TOOLS,
            "active_definition_byte_limit": MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES,
            "active_definition_bytes": self.active_definition_bytes(),
            "evidence_required_schema_activation_count": self.evidence_required_schema_activation_count,
            "current_evidence_required_schema_activation": self.current_evidence_required_schema_activation(),
            "runtime": runtime,
        }))
    }

    fn model_handoff_note(&self) -> Option<CodingHandoffNote> {
        self.runtime.model_handoff_note()
    }

    fn qualification_evidence_snapshot(&self) -> Option<Value> {
        let runtime = self.runtime.qualification_evidence_snapshot()?;
        Some(json!({
            "catalog_revision": self.runtime.catalog().revision(),
            "loaded_tools": self.loaded,
            "runtime": runtime,
        }))
    }

    fn sliced_pre_completion_config(&self) -> CodingSlicedAuditConfig {
        self.runtime.sliced_pre_completion_config()
    }

    fn model_progress_update(&self) -> Option<Value> {
        let runtime = self.runtime.model_progress_update()?;
        Some(json!({
            "kind": "dynamic_tool_runtime_progress_v2",
            "catalog_revision": self.runtime.catalog().revision(),
            "evidence_required_schema_activation_count": self.evidence_required_schema_activation_count,
            "current_evidence_required_schema_activation": self.current_evidence_required_schema_activation(),
            "runtime": runtime,
        }))
    }

    fn non_progress_signature(&self) -> Option<Value> {
        self.runtime.non_progress_signature()
    }

    fn repair_problem_observation(&self) -> Option<CodingRepairProblemObservation> {
        self.runtime.repair_problem_observation()
    }

    fn pre_completion_candidate(&self) -> Option<CodingPreCompletionCandidate> {
        self.runtime.pre_completion_candidate()
    }

    fn sliced_pre_completion_source(&self) -> Option<CodingSlicedAuditSource> {
        self.runtime.sliced_pre_completion_source()
    }

    fn pre_completion_context_route(
        &self,
        source: &CodingSlicedAuditSource,
    ) -> Option<CodingContextRoute> {
        self.runtime.pre_completion_context_route(source)
    }

    fn independently_verify_completion(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<CodingCompletionVerification>, Self::Error> {
        self.runtime
            .independently_verify_completion(cancelled)
            .map_err(DynamicCatalogEnvironmentError::Runtime)
    }

    fn model_tool_call_constraint(&self) -> Option<ToolCallConstraint> {
        let name = self.runtime.required_model_tool()?;
        let arguments = self.runtime.required_model_arguments()?;
        self.definitions
            .iter()
            .any(|definition| definition.name == name)
            .then(|| ToolCallConstraint {
                name: name.to_owned(),
                arguments,
            })
    }

    fn prepare_output_limited_tool_call(
        &mut self,
        fragment: &IncompleteToolCall,
    ) -> Result<Option<ToolCallProposal>, Self::Error> {
        let name = ToolName::parse(fragment.name.clone())?;
        let Some(expected_revision) = self.loaded.get(&name).copied() else {
            return Ok(None);
        };
        if name.as_str() != "draft.append"
            || self
                .runtime
                .required_model_tool()
                .is_some_and(|required| required != name.as_str())
            || !self.runtime.model_tool_admitted(&name)
            || self
                .runtime
                .catalog()
                .tool_definition(expected_revision, &name)
                .is_err()
        {
            return Ok(None);
        }
        self.runtime
            .prepare_output_limited_tool_call(expected_revision, &name, fragment)
            .map_err(DynamicCatalogEnvironmentError::Runtime)
    }
}

#[derive(Debug, Error)]
pub enum DynamicCatalogEnvironmentError<E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    #[error("dynamic tool runtime failed: {0}")]
    Runtime(E),
    #[error("dynamic tool control arguments failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("dynamic tool identity failed: {0}")]
    Identity(#[from] crate::ToolIdentityError),
    #[error("plan-scoped tool focus failed: {0}")]
    PlanToolFocus(String),
    #[error("dynamic catalog restart state failed: {0}")]
    State(String),
}

fn validate_plan_tool_focus(
    active_plan_node_id: &str,
    focus: &PlanToolFocus,
) -> Result<(), String> {
    if active_plan_node_id.trim() != active_plan_node_id
        || active_plan_node_id.is_empty()
        || active_plan_node_id.len() > 256
        || focus.preferred_tools.is_empty()
        || focus.preferred_tools.len() > 3
        || focus.reason.trim().is_empty()
        || focus.reason.len() > 16 * 1024
    {
        return Err("invalid plan-node tool-focus contract".into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadRequest {
    #[serde(default)]
    catalog_revision: Option<u64>,
    name: String,
}

/// Exact controller-owned discovery contracts shared by qualification and the
/// cumulative production model-input verifier. These controls do not grant
/// execution capabilities or count toward the five active action-tool limit.
#[must_use]
pub fn catalog_control_definitions(allow_additional_tool_requests: bool) -> Vec<ToolDefinition> {
    let mut definitions = vec![
        ToolDefinition {
            name: CATALOG_SEARCH_TOOL.into(),
            description: "Known tool: query=its exact name, required_capabilities=[], max_results=1 loads its schema without helper selection. Otherwise describe the operation. Call loaded tools directly; use catalog.load only when offered. No action executes; schemas arrive next turn.".into(),
            input_schema: json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string", "minLength": 1, "maxLength": 2048,
                        "description": "Immediate operation and target state. After a mismatch, include the failed tool and observed state; say retry only when the same tool is intended."
                    },
                    "required_capabilities": {
                        "type": "array",
                        "maxItems": 64,
                        "description": "Exact policy capability filter. Use [] unless the controller supplied declared capability IDs.",
                        "items": {"type": "string", "minLength": 1, "maxLength": 128}
                    },
                    "max_results": {"type": "integer", "minimum": 1, "maximum": 32}
                },
                "required": ["query", "required_capabilities", "max_results"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: CATALOG_LOAD_TOOL.into(),
            description: "Load a tool's full instructions, or switch to a different execution tool. If your next action needs a different tool, call catalog.load for that tool first, then call the loaded tool directly. Loading runs no project action; resource prerequisites still apply.".into(),
            input_schema: json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "catalog_revision": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional compatibility field. The controller resolves the exact live catalog revision; omit this field."
                    },
                    "name": {"type": "string", "minLength": 1, "maxLength": 128,
                        "description": "Exact registered name, for example file.read or process.run; not a sentence, projected family or action label."}
                },
                "required": ["name"],
                "additionalProperties": false
            }),
        },
    ];
    if allow_additional_tool_requests {
        definitions.push(ToolDefinition {
            name: CATALOG_REQUEST_TOOL.into(),
            description: "Record a capability request when no current tool can achieve a needed plan outcome. Recording does not install a tool or change the current turn.".into(),
            input_schema: json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "requested_outcome": {"type": "string", "minLength": 1, "maxLength": 2048},
                    "required_capabilities": {
                        "type": "array",
                        "maxItems": 64,
                        "items": {"type": "string", "minLength": 1, "maxLength": 128}
                    },
                    "reason": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "plan_node_id": {"type": ["string", "null"], "minLength": 1, "maxLength": 256}
                },
                "required": ["requested_outcome", "required_capabilities", "reason", "plan_node_id"],
                "additionalProperties": false
            }),
        });
    }
    definitions
}

fn catalog_failure(error: &CatalogError) -> Value {
    let error_code = match error {
        CatalogError::StaleCatalog { .. } => "stale_catalog",
        CatalogError::UnknownTool(_) => "unknown_tool",
        CatalogError::ToolNotQualified(_) => "tool_not_qualified",
        CatalogError::ToolUnavailable(_) => "tool_unavailable",
        _ => "catalog_error",
    };
    json!({
        "status": "failed",
        "error_code": error_code,
        "message": error.to_string(),
        "recoverable": true
    })
}
