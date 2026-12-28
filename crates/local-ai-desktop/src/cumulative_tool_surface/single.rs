//! Optional presentation experiment: discovery and one exact operation.
//! The complete runtime, executors, sessions and evidence remain unchanged.
pub use crate::tool_surface_state::SingleToolSlot;
use super::{
    CATALOG_AUTO_SEARCH_TOOL, CATALOG_LOAD_TOOL, CATALOG_SEARCH_TOOL,
    CodingQualificationEnvironment, CumulativeModelToolSurface, CumulativeSemanticToolCandidate,
    CumulativeSemanticToolSelector, CumulativeToolProposalDisposition, CumulativeToolSurfaceError,
    EffectClass, QualificationToolRuntime, Sha256Digest, ToolCallProposal,
    ToolCatalog, ToolName, ToolSearchRequest, Value, is_controller_tool, json,
};
use local_ai_core::{EgressPolicy, Locality, ToolDefinition, ToolSchemaLimits};
use local_ai_tools::{
    QualificationState, ToolDescriptor, ToolHealth, ToolHealthState, ToolRegistration,
    ToolResourceCost, ToolVersion,
};


impl CumulativeModelToolSurface {
    pub fn bind_schema_mode_from_environment(
        &mut self,
    ) -> Result<(), CumulativeToolSurfaceError> {
        match local_ai_core::tool_presentation::var("LOCAL_AI_FIXED_HELPER_RECOMMENDATIONS").as_deref() {
            Err(std::env::VarError::NotPresent) => (),
            Ok("1" | "5") if matches!(local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SCHEMA_MODE").as_deref(), Ok("current" | "requested")) => (),
            _ => return Err(CumulativeToolSurfaceError::InvalidRecommendationLimit),
        }
        match local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_ARGUMENT_STYLE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("named" | "numbered" | "readable") => (),
            _ => return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff),
        }
        match local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SCHEMA_MODE").as_deref() {
            Err(std::env::VarError::NotPresent) => (),
            Ok("current") => {
                self.single_tool_slot = None;
                self.requested_tool_schemas = None;
            }
            Ok("single") if self.owner_monitored => {
                self.requested_tool_schemas = None;
                self.single_tool_slot
                    .get_or_insert_with(SingleToolSlot::default);
            }
            Ok("requested") if self.owner_monitored => {
                self.single_tool_slot = None;
                self.requested_tool_schemas
                    .get_or_insert_with(super::RequestedToolSchemas::default);
                if !self.uses_numbered_arguments() && !self.uses_readable_arguments() {
                    self.state_version = super::REQUESTED_TOOL_SCHEMA_STATE_VERSION;
                }
            }
            _ => return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff),
        }
        if super::permanent::enabled() {
            let p = self.requested_tool_schemas.as_mut()
                .ok_or(CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
            p.permanent_guidance = true;
            p.direct_goal_controls = true;
            p.direct_plan_read = true;
            p.direct_name_loading = true;
            p.retain_until_replaced = false;
            p.success_unload_policy = None;
            p.slot_capacity = None;
            p.slots.clear();
            p.slot_recency.clear();
            p.automatic_lru = false;
            p.auto_load_on_miss = false;
            p.auto_execute_on_load = false;
            p.optional_schema_loading = true;
            p.last_automatic_load = None;
            return Ok(());
        }
        if let Some(p) = self.requested_tool_schemas.as_mut().filter(|p| p.permanent_guidance) {
            // Explicitly returning to the original presentation clears help,
            // never jobs, files, sessions, results or conversation state.
            p.permanent_guidance = false;
            p.guidance_compacted_through = None;
            p.research_guidance_operations.clear();
            p.active.clear();
            p.automatic.clear();
        }
        if let Some(pending)=self.requested_tool_schemas.as_mut() { pending.direct_goal_controls=true; pending.direct_plan_read=true; }
        if let Some(slot)=self.single_tool_slot.as_mut() { slot.direct_goal_controls=true; slot.direct_plan_read=true; }
        if super::direct_load_enabled() && let Some(pending)=self.requested_tool_schemas.as_mut() {
            pending.direct_name_loading=true;
        }
        if local_ai_core::tool_presentation::var("LOCAL_AI_RETAIN_LOADED_TOOL").as_deref()==Ok("1")
            && let Some(pending)=self.requested_tool_schemas.as_mut() {
            pending.retain_until_replaced=true;
        }
        if let Some(p)=self.requested_tool_schemas.as_mut() {
            p.success_unload_policy=match local_ai_core::tool_presentation::var("LOCAL_AI_UNLOAD_SUCCESS").as_deref() {
                Ok("selective")=>Some(super::requested::SuccessUnloadPolicy::Selective),
                Ok("all")=>Some(super::requested::SuccessUnloadPolicy::All),
                Err(std::env::VarError::NotPresent)|Ok("retain")=>None,
                _=>return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff),
            };
        }
        match local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SLOT_REPLACEMENT").as_deref() {
            Ok("lru") => { if let Some(p)=self.requested_tool_schemas.as_mut() { p.automatic_lru=true; } },
            Err(std::env::VarError::NotPresent) | Ok("explicit") => (),
            _ => return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff),
        }
        if let Some(capacity)=super::slots::configured_capacity() {
            if let Some(p)=self.requested_tool_schemas.as_mut() {
                if p.slot_capacity.is_none(){p.slot_capacity=Some(capacity);p.slots=vec![None;capacity];for (i,n) in p.active.iter().filter(|n|!is_controller_tool(n.as_str())).take(capacity).enumerate(){p.slots[i]=Some(n.clone());}}
            }
        }
        match local_ai_core::tool_presentation::var("LOCAL_AI_AUTO_LOAD_ON_MISS").as_deref() {
            Ok("1") | Err(std::env::VarError::NotPresent) => if let Some(p) = self.requested_tool_schemas.as_mut() {
                p.auto_load_on_miss = p.direct_name_loading && p.automatic_lru && p.slot_capacity.is_some();
            },
            Ok("0") => if let Some(p) = self.requested_tool_schemas.as_mut() { p.auto_load_on_miss=false; },
            _ => return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff),
        }
        match local_ai_core::tool_presentation::var("LOCAL_AI_AUTO_EXECUTE_ON_LOAD").as_deref() {
            Ok("1") => {
                let p = self.requested_tool_schemas.as_mut()
                    .filter(|p| p.auto_load_on_miss && p.automatic_lru && p.direct_name_loading && p.slot_capacity.is_some())
                    .ok_or(CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
                p.auto_execute_on_load = true;
            }
            Ok("0") => if let Some(p) = self.requested_tool_schemas.as_mut() { p.auto_execute_on_load = false; },
            Err(std::env::VarError::NotPresent) => (),
            _ => return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff),
        }
        if let Some(p)=self.requested_tool_schemas.as_mut() {p.optional_schema_loading=true;}
        Ok(())
    }

    pub(super) fn direct_name_loading(&self) -> bool {
        self.requested_tool_schemas.as_ref().is_some_and(|p|p.direct_name_loading)
    }

    pub(super) fn direct_goal_controls(&self)->bool {
        self.owner_monitored && (self.requested_tool_schemas.as_ref().is_some_and(|p|p.direct_goal_controls) || self.single_tool_slot.as_ref().is_some_and(|s|s.direct_goal_controls))
    }

    pub(super) fn direct_plan_read(&self)->bool {
        self.owner_monitored && (self.requested_tool_schemas.as_ref().is_some_and(|p|p.direct_plan_read) || self.single_tool_slot.as_ref().is_some_and(|s|s.direct_plan_read))
    }

    pub(super) fn direct_simple_tool(&self, raw:&str)->bool {
        self.permanent_guidance() && super::permanent::PERMANENT.contains(&raw)
            || self.direct_goal_controls() && matches!(raw,"project.map"|"project.instructions"|"project.navigate"|"credential.list"|"credential.revoke"|"credential.handle.revoke"|"browser.capture"|"browser.session.close")
    }

    pub(super) fn single_selected_tools(&self) -> Vec<ToolName> {
        let mut names = vec![ToolName::parse(if self.permanent_guidance() {super::permanent::EXPLORE_TOOL} else if self.direct_name_loading() {CATALOG_LOAD_TOOL} else {CATALOG_SEARCH_TOOL}).expect("discovery control")];
        if self.owner_monitored && crate::persistent_memory_tools::enabled(){
            names.extend(crate::persistent_memory_tools::TOOLS.iter().map(|name|ToolName::parse(*name).expect("memory control")));
        }
        if self.owner_monitored && crate::communication::enabled() {
            names.push(ToolName::parse(crate::communication::TOOL).expect("communication control"));
        }
        if self.owner_monitored && !self.permanent_guidance() && crate::cumulative_research_notes::enabled() {
            names.push(ToolName::parse(crate::cumulative_research_notes::TOOL).expect("notes control name"));
        }
        if self.owner_monitored && crate::cumulative_skills::enabled() {
            names.push(ToolName::parse(crate::cumulative_skills::TOOL).expect("skill control name"));
        }
        if cfg!(test) && self.automatic_recommendation_limit != 0 {
            names.push(ToolName::parse(CATALOG_AUTO_SEARCH_TOOL).expect("auto search name"));
        }
        if let Some(selected) = self
            .single_tool_slot
            .as_ref()
            .and_then(|slot| slot.selected.as_ref())
            && self.guidance_definition(selected).is_some()
        {
            names.push(selected.clone());
        }
        if let Some(pending) = &self.requested_tool_schemas {
            names.extend(
                pending
                    .active
                    .iter()
                    .filter(|name| self.guidance_definition(name).is_some())
                    .cloned(),
            );
            if pending.read_patch_session {
                for raw in ["file.read", "file.patch"] {
                    let name = ToolName::parse(raw).expect("fixed editing tool name");
                    if !names.contains(&name) && self.guidance_definition(&name).is_some() {
                        names.push(name);
                    }
                }
            }
            if pending.browser_session {
                let name = ToolName::parse("browser.action").expect("browser action name");
                if !names.contains(&name) && self.guidance_definition(&name).is_some() {
                    names.push(name);
                }
            }
        }
        if self.direct_goal_controls() {
            for raw in crate::cumulative_goal_control::GOAL_TOOLS {
                let name=ToolName::parse(raw).expect("goal control name");
                if self.guidance_definition(&name).is_some() { names.push(name); }
            }
        }
        if self.direct_plan_read() {
            let name=ToolName::parse(crate::cumulative_tactical_plan::PLAN_READ_TOOL).expect("plan reader");
            if self.guidance_definition(&name).is_some() {names.push(name);}
        }
        for raw in ["project.map","project.instructions","project.navigate","credential.list","credential.revoke","credential.handle.revoke","browser.capture","browser.session.close"] {
            let name=ToolName::parse(raw).expect("simple direct tool");
            if self.direct_simple_tool(raw) && self.guidance_definition(&name).is_some() {names.push(name);}
        }
        if self.permanent_guidance() {
            for raw in super::permanent::PERMANENT {
                let name = ToolName::parse(*raw).expect("permanent tool name");
                if self.guidance_definition(&name).is_some() { names.push(name); }
            }
            // Bind all public contracts before inference. Compact rendering
            // separately selects common, instant and explored usage guidance.
            for registration in self.environment.runtime().catalog.registrations() {
                let name = registration.descriptor.name;
                if !name.as_str().starts_with("catalog.")
                    && self.guidance_definition(&name).is_some() {
                    names.push(name);
                }
            }
            if self.owner_monitored && crate::cumulative_research_notes::enabled() {
                names.push(ToolName::parse(crate::cumulative_research_notes::TOOL).expect("notes control"));
            }
        }
        // Eager controls may also be explicitly requested or recommended
        // during recovery. Present one exact schema without changing order.
        let mut seen = std::collections::BTreeSet::new();
        if crate::persistent_memory_tools::enabled(){names.retain(|name|name.as_str()!="project.instructions");}
        names.retain(|name| (!self.direct_name_loading() || name.as_str()!=CATALOG_SEARCH_TOOL)
            && (self.permanent_guidance() || !self.auto_execute_on_load() || self.optional_schema_loading() || name.as_str()!=CATALOG_LOAD_TOOL) && seen.insert(name.clone()));
        if self.permanent_guidance() { names.sort(); }
        names
    }

    pub(super) fn single_definition(&self, name: &ToolName) -> Option<ToolDefinition> {
        if name.as_str() == super::permanent::EXPLORE_TOOL && self.permanent_guidance() {
            return Some(super::permanent::definition());
        }
        if name.as_str() == CATALOG_LOAD_TOOL && self.permanent_guidance() { return None; }
        if name.as_str()==CATALOG_LOAD_TOOL {if let Some(capacity)=self.requested_tool_schemas.as_ref().and_then(|p|p.slot_capacity){
            let mut definition=super::slots::definition_with_policy(capacity, self.requested_tool_schemas.as_ref().is_some_and(|p| p.automatic_lru));
            if self.direct_goal_controls() {definition.description.push_str(" Listed simple project readers/map, browser capture/close and credential metadata/revocation are direct and occupy no slot; do not load them.");}
            if self.auto_execute_on_load() {
                definition.description.push_str(super::autoload::GUIDANCE);
            } else if self.requested_tool_schemas.as_ref().is_some_and(|p|p.auto_load_on_miss) {
                definition.description.push_str(" Calling a known available unloaded execution tool auto-loads its definition only and reports old/new replacements. No action executes; retry directly with the schema supplied next request. Explicit catalog.load remains available for advance loading.");
            }
            return Some(definition);
        }}
        // Retained file.list actions still replay through their pinned backend.
        // Fresh model discovery uses file.read for directories and text.
        if name.as_str() == "file.list" || !self.resource_applicable(name)
            || self.owner_monitored && crate::cumulative_planning_lock::enabled() && crate::cumulative_planning_lock::is_planning(name.as_str()) { return None; }
        if is_controller_tool(name.as_str()) {
            return self
                .available_tools()
                .contains(name)
                .then(|| crate::model_tool_definitions::catalog_control_definition(name.as_str()))
                .flatten();
        }
        let runtime = self.environment.runtime();
        runtime
            .model_tool_admitted(name)
            .then(|| {
                runtime
                    .catalog
                    .tool_definition(runtime.catalog.revision(), name)
                    .ok()
            })
            .flatten()
    }

    // Automatic suggestions prefer the combined lifecycle API. Explicit
    // searches, admitted calls and historical requests retain every leaf tool.
    fn unified_worker_alternative(&self, name: &str) -> bool {
        let root = if name.starts_with("terminal.session.") { "terminal.session" }
            else if name.starts_with("process.job.") { "process.job" } else { return false; };
        self.single_definition(&ToolName::parse(root).expect("worker root")).is_some()
    }

    /// A separate metadata index, never the executable runtime catalog.
    /// Built-in controls are marked Candidate here rather than manufacturing
    /// external-tool qualification receipts. Their existing Rust admission and
    /// stores still own execution; search grants nothing.
    pub fn single_discovery_index(&self) -> Result<ToolCatalog, CumulativeToolSurfaceError> {
        let runtime = self.environment.runtime();
        let mut index = ToolCatalog::new(ToolSchemaLimits::default());
        for registration in runtime.catalog.registrations() {
            if self.single_definition(&registration.descriptor.name).is_some() {
                index.register(registration)?;
            }
        }
        for name in self.available_tools() {
            if !is_controller_tool(name.as_str()) || name.as_str().starts_with("catalog.") {
                continue;
            }
            let Some(definition) = self.single_definition(&name) else {
                continue;
            };
            let digest = Sha256Digest::hash(
                &serde_json::to_vec(&definition)
                    .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?,
            );
            let effects = if matches!(name.as_str().rsplit_once('.'), Some((_, "read" | "status")))
            {
                vec![EffectClass::ReadOnly]
            } else {
                vec![EffectClass::WorkspaceMutation]
            };
            index.register(ToolRegistration {
                descriptor: ToolDescriptor {
                    name: name.clone(),
                    version: ToolVersion::parse("1").expect("version"),
                    title: name.to_string(),
                    summary: definition.description.chars().take(2_000).collect(),
                    keywords: name
                        .as_str()
                        .split('.')
                        .map(str::to_owned)
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect(),
                    effects,
                    locality: Locality::SameMachine,
                    egress_policy: EgressPolicy::Offline,
                    required_capabilities: Vec::new(),
                    resource_cost: ToolResourceCost::default(),
                    adapter_revision: "native-control-discovery-only-v1".into(),
                    adapter_sha256: digest,
                    runtime_sha256: None,
                    health: ToolHealth {
                        state: ToolHealthState::Available,
                        checked_at_ms: 0,
                        detail: "Search metadata only; execution uses the existing native control."
                            .into(),
                    },
                    qualification: QualificationState::Candidate,
                    qualification_evidence_sha256: None,
                },
                input_schema: definition.input_schema,
                output_schema: None,
            })?;
        }
        Ok(index)
    }

    pub(super) fn single_discovery(
        &mut self,
        call: &ToolCallProposal,
        selector: Option<&mut dyn CumulativeSemanticToolSelector>,
        observed_at_ms: i64,
    ) -> Result<CumulativeToolProposalDisposition, CumulativeToolSurfaceError> {
        if self.direct_name_loading() && call.name==CATALOG_SEARCH_TOOL {
            return Ok(result(json!({"status":"failed","error_code":"manual_search_not_exposed","recoverable":true,"instruction":if self.auto_execute_on_load() {"Call a known available tool directly. No project action executed."} else {"Known tool: catalog.load(name). No project action executed."}})));
        }
        if self.permanent_guidance() && matches!(call.name.as_str(),CATALOG_LOAD_TOOL|super::permanent::EXPLORE_TOOL) {
            return self.load_permanent_guidance(call);
        }
        if self.direct_name_loading() && call.name==CATALOG_LOAD_TOOL {
            if self.requested_tool_schemas.as_ref().is_some_and(|p|p.slot_capacity.is_some()){return self.load_slots(call);}
            let Some(raw)=call.arguments.get("name").and_then(Value::as_str) else {
                return Ok(result(json!({"status":"failed","error_code":"exact_tool_name_required","recoverable":true,"instruction":"Provide name=an exact registered tool name, not a sentence."})));
            };
            if raw == "file.list" {
                return Ok(result(json!({"status":"failed","error_code":"tool_retired","requested":raw,"recoverable":true,"replacement":"file.read","instruction":"Load file.read. Use path=. for root directory entries, a project-relative directory for its entries, or a file path for text. No alternate tool was loaded and no project action executed."})));
            }
            let Ok(name)=ToolName::parse(raw) else {
                return Ok(result(json!({"status":"failed","error_code":"unknown_tool_name","recoverable":true,"requested":raw})));
            };
            if self.single_definition(&name).is_none() {
                return Ok(result(json!({"status":"failed","error_code":"tool_unavailable_or_prerequisite_missing","requested":raw,"recoverable":true,"instruction":"No alternate tool was loaded. Check the name or create the required resource first."})));
            }
            self.focus_requested_tool(&name)?;
            self.clear_routed_route();self.post_discovery_tool=None;self.post_discovery_allows_load=false;
            self.automatic_discovery=None;
            let artifact_once=matches!(raw, local_ai_tools::ARTIFACT_IMPORT_TOOL | local_ai_tools::ARTIFACT_DOWNLOAD_TOOL);
            let retained=self.requested_tool_schemas.as_ref().is_some_and(|p|p.retain_until_replaced)
                && !artifact_once;
            return Ok(result(json!({"status":"passed","loaded":raw,"activated_tools":[raw],"effective_next_turn":true,"schema_lifetime":if retained {"until_replaced"} else {"until_operation_finishes"},"semantic_router":{"mode":"exact_name","helper_used":false},"instruction":if artifact_once {"The schema is supplied next turn; call the tool directly. After a successful call its schema unloads. Failed calls keep it loaded for retry. To use it again after success, load it again with catalog.load. Core controls remain available. Loading executes no project action."} else if retained {"The schema is supplied next turn and remains callable after execution and restart. Call it directly again when needed; loading a different execution tool replaces it. Core controls remain available. Current arguments, resources and write state are still validated."} else {"The current schema is supplied next turn; then call the tool directly. Loading executes no project action. Existing schema lifetimes and resource checks remain in force."}})));
        }
        let automatic = cfg!(test) && call.name == CATALOG_AUTO_SEARCH_TOOL;
        if automatic && self.automatic_recommendation_limit == 0 {
            return Ok(result(
                json!({"status":"failed","error_code":"automatic_search_disabled",
                "instruction":"Use catalog.search for manual discovery."}),
            ));
        }
        let request = match single_search_request(call) {
            Ok(request) => request,
            Err(feedback) => return Ok(result(feedback)),
        };
        if !(1..=32).contains(&request.max_results) {
            return Ok(result(
                json!({"status":"failed","error_code":"invalid_discovery_arguments",
                "message":"max_results must be between 1 and 32","recoverable":true}),
            ));
        }
        let request_lifetime = self.requested_tool_schemas.is_some();
        let recommendation_limit = if request_lifetime {
            usize::from(request.max_results)
        } else {
            1
        };
        let index = self.single_discovery_index()?;
        let mut preview = request.clone();
        preview.max_results = request.max_results.max(16);
        let found = match index.search_distinct_contracts(&preview, |name: &ToolName| {
            self.single_definition(name).is_some()
                && !(automatic && self.unified_worker_alternative(name.as_str()))
        }) {
            Ok(found) => found,
            Err(error) => {
                return Ok(result(
                    json!({"status":"failed","error_code":"invalid_discovery_arguments",
                "message":error.to_string(),"recoverable":true}),
                ));
            }
        };
        let candidates = found
            .matches
            .iter()
            .map(|matched| CumulativeSemanticToolCandidate {
                name: matched.tool.descriptor.name.clone(),
                title: matched.tool.descriptor.title.clone(),
                summary: matched.tool.descriptor.summary.chars().take(384).collect(),
                effects: matched.tool.descriptor.effects.clone(),
                required_capabilities: matched
                    .tool
                    .descriptor
                    .required_capabilities
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                lexical_relevance_score: matched.relevance_score,
            })
            .collect::<Vec<_>>();
        let (chosen, mode, evidence, helper_error) = if request_lifetime {
            choose_requested_tools(
                &index,
                &request.query,
                &candidates,
                automatic,
                selector,
                recommendation_limit,
                observed_at_ms,
            )
        } else {
            let choice = choose_single_tool(
                &index,
                &request.query,
                &candidates,
                automatic,
                selector,
                observed_at_ms,
            );
            (
                choice.name.into_iter().collect(),
                choice.mode,
                choice.evidence,
                choice.helper_error,
            )
        };
        if chosen.is_empty() {
            return Ok(result(
                json!({"status":"passed","activated_tools":[],"result":{"matches":[]},
                "instruction":"No matching tool. Describe the immediate operation more precisely."}),
            ));
        }
        if automatic && self.direct_name_loading() {
            return Ok(result(json!({"status":"passed","discovery_mode":"automatic",
                "recommended_tools":chosen,"activated_tools":[],"already_active_tools":[],
                "deferred_tools":chosen,"effective_next_turn":false,
                "catalog_revision":self.environment.runtime().catalog.revision(),
                "semantic_router":{"mode":mode,"candidate_count":candidates.len(),
                    "selection_evidence_sha256":evidence,"helper_failure":helper_error},
                "instruction":if self.auto_execute_on_load() {"Recommendations are names only. Call the chosen tool directly; its definition loads automatically and the same call is validated and executed. Search itself executes no project action."} else {"Names only. Use catalog.load(name=NAME) for the chosen tool, or call it directly if already loaded. Search executes no action and loads no schemas."}})));
        }
        let first = &chosen[0];
        if !request_lifetime && !is_controller_tool(first.as_str()) {
            let loaded = self.environment.execute(
                &ToolCallProposal {
                    call_id: call.call_id,
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"name":first}),
                },
                &mut || false,
            )?;
            if loaded["status"] != "passed" {
                return Ok(result(loaded));
            }
        }
        self.clear_routed_route();
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        if request_lifetime {
            for name in &chosen {
                if automatic {
                    self.focus_requested_recommendation(name)?;
                } else {
                    self.focus_requested_tool(name)?;
                }
            }
        } else {
            self.single_tool_slot
                .as_mut()
                .expect("single mode")
                .selected = Some(first.clone());
        }
        // The exact schema is supplied through the next request's tool binding.
        // Do not also retain it inside search-result text after it is replaced.
        let matches = found
            .matches
            .into_iter()
            .filter(|matched| chosen.contains(&matched.tool.descriptor.name))
            .map(|matched| {
                let d = matched.tool.descriptor;
                json!({"tool":{"descriptor":{"name":d.name,"title":d.title,
                    "summary":d.summary,"effects":d.effects}},
                    "relevance_score":matched.relevance_score})
            })
            .collect::<Vec<_>>();
        let alternatives = candidates
            .iter()
            .filter(|c| !chosen.contains(&c.name))
            .take(5)
            .map(|c| c.name.clone())
            .collect::<Vec<_>>();
        let loaded_tools = self
            .single_selected_tools()
            .into_iter()
            .filter(|name| !name.as_str().starts_with("catalog."))
            .collect::<Vec<_>>();
        Ok(result(
            json!({"status":"passed","discovery_mode":if automatic {"automatic"} else {"manual"},
            "catalog_revision":self.environment.runtime().catalog.revision(),"activated_tools":chosen,
            "requested_max_results":request.max_results,"effective_max_results":recommendation_limit,
            "recommendation_count_source":if automatic && super::fixed_helper_recommendations().is_some() {"platform_fixed"} else {"request"},
            "already_active_tools":[],"deferred_tools":[],"effective_next_turn":true,
            "active_tool_limit":if request_lifetime {None} else {Some(1)},
            "schema_lifetime":if request_lifetime {"until_operation_finishes"} else {"until_replaced"},
            "loaded_tools":loaded_tools,
            "result":{"matches":matches},"alternative_names":alternatives,"semantic_router":{"mode":mode,"candidate_count":candidates.len(),
                "selected_tool":first,"selected_tools":chosen,"recommendation_limit":recommendation_limit,
                "selection_evidence_sha256":evidence,"helper_failure":helper_error},
            "instruction":if request_lifetime {
                "Requested schemas are available next turn. file.patch also keeps file.read available: read, patch, continue in the same or another file without searching again. This editing pair releases after a successful different operation. Paged file reads keep file.read until the final page or a successful different operation. Browser interactions keep browser.action available while a session remains usable; current resource state still limits permitted actions. Other completed calls release their schemas; failed calls and unfinished writes retain them. Search executes no project action."
            } else {
                "The selected operation is available next turn. Reuse it as needed; search again to replace it. Search executes no project action."
            }}),
        ))
    }
}

fn single_search_request(call: &ToolCallProposal) -> Result<ToolSearchRequest, Value> {
    if call.name == CATALOG_LOAD_TOOL {
        let name = call
            .arguments
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| json!({"status":"failed","error_code":"invalid_discovery_arguments"}))?;
        Ok(ToolSearchRequest {
            query: name.into(),
            required_capabilities: Vec::new(),
            max_results: 1,
        })
    } else {
        decode_search_request(call, if call.name == CATALOG_AUTO_SEARCH_TOOL {
            super::fixed_helper_recommendations()
        } else { None })
    }
}

fn decode_search_request(call: &ToolCallProposal, fixed_count: Option<usize>) -> Result<ToolSearchRequest,Value> {
    let mut arguments=call.arguments.clone();
    if let Some(count)=fixed_count {
        let object=arguments.as_object_mut().ok_or_else(||json!({"status":"failed","error_code":"invalid_discovery_arguments"}))?;
        if object.contains_key("max_results") {
            return Err(json!({"status":"failed","error_code":"invalid_discovery_arguments",
                "message":"Automatic recommendation count is platform-owned; omit max_results.","recoverable":true}));
        }
        object.insert("max_results".into(),json!(count));
    }
    serde_json::from_value::<ToolSearchRequest>(arguments).map_err(|error| {
        json!({"status":"failed","error_code":"invalid_discovery_arguments",
            "message":error.to_string(),"recoverable":true})
    })
}

struct SingleChoice {
    name: Option<ToolName>,
    mode: &'static str,
    evidence: Option<Sha256Digest>,
    helper_error: Option<String>,
}

/// Explicit requests use their own result bound, independently of the small
/// initial automatic recommendation. Existing pending schemas are retained.
fn choose_requested_tools(
    index: &ToolCatalog,
    query: &str,
    candidates: &[CumulativeSemanticToolCandidate],
    automatic: bool,
    mut selector: Option<&mut dyn CumulativeSemanticToolSelector>,
    limit: usize,
    observed_at_ms: i64,
) -> (
    Vec<ToolName>,
    &'static str,
    Option<Sha256Digest>,
    Option<String>,
) {
    if let Some(exact) = candidates
        .iter()
        .find(|candidate| candidate.name.as_str() == query.trim())
        && (!automatic || super::fixed_helper_recommendations().is_none())
    {
        return (vec![exact.name.clone()], "exact_name", None, None);
    }
    let fallback = || {
        candidates
            .iter()
            .take(limit)
            .map(|candidate| candidate.name.clone())
            .collect()
    };
    if !automatic || candidates.len() < 2 {
        return (fallback(), "lexical", None, None);
    }
    let Some(selector) = selector.as_mut() else {
        return (fallback(), "lexical", None, None);
    };
    selector.bind_catalog(index);
    match selector.select_tools(index.revision(), query, candidates, limit, observed_at_ms) {
        Ok(Some(selection)) => {
            let mut selected = vec![selection.tool];
            selected.extend(selection.additional_tools);
            let valid = selected.len() <= limit
                && (super::fixed_helper_recommendations().is_none() || selected.len() == limit.min(candidates.len()))
                && selected
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == selected.len()
                && selected
                    .iter()
                    .all(|name| candidates.iter().any(|candidate| &candidate.name == name));
            if valid {
                (
                    selected,
                    "small_model",
                    Some(selection.evidence_sha256),
                    None,
                )
            } else {
                (
                    fallback(),
                    "lexical_fallback",
                    Some(selection.evidence_sha256),
                    Some("helper returned duplicate, excess or out-of-set tools".into()),
                )
            }
        }
        Ok(None) => (fallback(), "lexical", None, None),
        Err(error) => (
            fallback(),
            "lexical_fallback",
            None,
            Some(error.chars().take(512).collect()),
        ),
    }
}

fn choose_single_tool(
    index: &ToolCatalog,
    query: &str,
    candidates: &[CumulativeSemanticToolCandidate],
    automatic: bool,
    mut selector: Option<&mut dyn CumulativeSemanticToolSelector>,
    observed_at_ms: i64,
) -> SingleChoice {
    let exact = candidates
        .iter()
        .find(|candidate| candidate.name.as_str() == query.trim());
    let mut chosen = exact
        .or_else(|| candidates.first())
        .map(|candidate| candidate.name.clone());
    let mut mode = if exact.is_some() {
        "exact_name"
    } else {
        "lexical"
    };
    let mut evidence = None;
    let mut helper_error = None;
    if automatic
        && exact.is_none()
        && candidates.len() > 1
        && let Some(selector) = selector.as_mut()
    {
        selector.bind_catalog(index);
        match selector.select_tool(index.revision(), query, candidates, observed_at_ms) {
            Ok(Some(selection))
                if candidates
                    .iter()
                    .any(|candidate| candidate.name == selection.tool)
                    && selection.additional_tools.is_empty() =>
            {
                chosen = Some(selection.tool);
                mode = "small_model";
                evidence = Some(selection.evidence_sha256);
            }
            Ok(Some(_)) => {
                helper_error = Some("helper selected outside the current candidate set".to_owned());
            }
            Ok(None) => (),
            Err(error) => helper_error = Some(error.chars().take(512).collect()),
        }
    }
    SingleChoice {
        name: chosen,
        mode,
        evidence,
        helper_error,
    }
}

fn result(result: Value) -> CumulativeToolProposalDisposition {
    CumulativeToolProposalDisposition::ControllerResult { result }
}

#[cfg(test)]
mod tests {
    use super::super::{
        CumulativeSemanticToolSelection, CumulativeToolCatalog, CumulativeToolSurfaceScope,
        PlanToolFocus,
    };
    use super::*;
    use crate::cumulative_tactical_plan::{PLAN_READ_TOOL, PLAN_SET_TOOL, PLAN_UPDATE_TOOL};
    use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId};

    fn fixture() -> (
        CumulativeToolCatalog,
        CumulativeModelToolSurface,
        PlanToolFocus,
    ) {
        let catalog = crate::cumulative_catalog::full_catalog_stress_fixture();
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "Full accepted platform fixture".into(),
        };
        let mut surface = CumulativeModelToolSurface::open(&catalog, scope, &focus).unwrap();
        surface.bind_owner_monitoring(true);
        surface.single_tool_slot = Some(SingleToolSlot::default());
        (catalog, surface, focus)
    }

    fn search(surface: &mut CumulativeModelToolSurface, query: &str) -> Value {
        let outcome = surface
            .propose(&ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_SEARCH_TOOL.into(),
                arguments: json!({"query":query,
                "required_capabilities":[],"max_results":1}),
            })
            .unwrap();
        let CumulativeToolProposalDisposition::ControllerResult { result } = outcome else {
            panic!("discovery must execute no action");
        };
        result
    }

    #[test]
    fn current_directory_listing_uses_read_and_retires_list_discovery() {
        let (_catalog, mut surface, _) = fixture();
        surface.single_tool_slot=None;
        let mut pending=super::super::RequestedToolSchemas::default();
        pending.direct_name_loading=true;
        surface.requested_tool_schemas=Some(pending);
        assert!(surface.single_definition(&ToolName::parse("file.list").unwrap()).is_none());
        let index=surface.single_discovery_index().unwrap();
        assert!(!index.registrations().iter().any(|r|r.descriptor.name.as_str()=="file.list"));
        assert!(index.registrations().iter().any(|r|r.descriptor.name.as_str()=="file.read"));
        for name in ["file.read","file.list"] {
            let call=ToolCallProposal {call_id:MessageId::new(),name:CATALOG_LOAD_TOOL.into(),arguments:json!({"name":name})};
            let outcome=surface.single_discovery(&call,None,100).unwrap();
            let CumulativeToolProposalDisposition::ControllerResult {result}=outcome else {panic!("load executes no native action")};
            if name=="file.read" {assert_eq!(result["status"],"passed");}
            else {assert_eq!(result["error_code"],"tool_retired");assert_eq!(result["replacement"],"file.read");}
        }
        assert!(surface.single_selected_tools().iter().any(|n|n.as_str()=="file.read"));
        assert!(!surface.single_selected_tools().iter().any(|n|n.as_str()=="file.list"));
    }

    #[test]
    fn fixed_helper_count_is_injected_by_platform_and_cannot_be_overridden() {
        let mut call=ToolCallProposal {call_id:MessageId::new(),name:CATALOG_AUTO_SEARCH_TOOL.into(),
            arguments:json!({"query":"read source","required_capabilities":[]})};
        assert_eq!(decode_search_request(&call,Some(5)).unwrap().max_results,5);
        for count in [1,3,5,32] {
            call.arguments["max_results"]=json!(count);
            assert!(decode_search_request(&call,Some(5)).is_err());
        }
        call.name=CATALOG_SEARCH_TOOL.into();
        assert_eq!(decode_search_request(&call,None).unwrap().max_results,32);
    }

    #[test]
    fn single_slot_replaces_schema_preserves_catalog_and_restarts_native_control() {
        let (catalog, mut surface, focus) = fixture();
        let original_catalog = catalog.receipt().integrity_sha256;
        assert!(
            surface
                .selected_tools()
                .iter()
                .all(|n| n.as_str().starts_with("catalog."))
        );
        let discovery = search(&mut surface, "file.read");
        assert_eq!(discovery["status"], "passed");
        assert!(
            discovery["result"]["matches"][0]["tool"]
                .get("input_schema")
                .is_none()
        );
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|n| n.as_str() == "file.read")
        );
        let read = surface.selected_tools();
        assert_eq!(
            read.iter()
                .filter(|n| !n.as_str().starts_with("catalog."))
                .count(),
            1
        );
        assert_eq!(
            search(&mut surface, "goal.create")["activated_tools"],
            json!(["goal.create"])
        );
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|n| n.as_str() == "file.read")
        );
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|n| n.as_str() == "goal.create")
        );
        let state = surface.state();
        let restored =
            CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state)
                .unwrap();
        assert_eq!(restored.state(), state);
        assert_eq!(restored.selected_tools(), surface.selected_tools());
        assert_eq!(catalog.receipt().integrity_sha256, original_catalog);
        assert_eq!(catalog.receipt().tool_count, 50);
    }

    #[test]
    fn single_slot_all_current_controls_and_external_operations_are_discoverable() {
        let (_catalog, mut surface, _) = fixture();
        let index = surface.single_discovery_index().unwrap();
        let names = index
            .registrations()
            .into_iter()
            .map(|r| r.descriptor.name)
            .collect::<Vec<_>>();
        assert!(names.iter().any(|n| n.as_str() == "goal.resume_after"));
        assert!(names.iter().any(|n| n.as_str() == "checklist"));
        assert!(names.iter().any(|n| n.as_str() == "problems"));
        for name in names {
            let value = search(&mut surface, name.as_str());
            assert_eq!(value["status"], "passed", "{name}: {value}");
            assert_eq!(value["activated_tools"], json!([name]), "{name}: {value}");
            assert_eq!(
                surface
                    .selected_tools()
                    .iter()
                    .filter(|n| !n.as_str().starts_with("catalog."))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn single_slot_repeated_calls_reuse_selection_and_stale_call_executes_nothing() {
        let (_catalog, mut surface, _) = fixture();
        search(&mut surface, "file.read");
        let state = surface.state();
        assert_eq!(surface.selected_tools(), surface.selected_tools());
        assert_eq!(surface.state(), state);
        search(&mut surface, "process.run");
        let stale = surface
            .propose(&ToolCallProposal {
                call_id: MessageId::new(),
                name: "file.read".into(),
                arguments: json!({"path":"secret.txt"}),
            })
            .unwrap();
        let CumulativeToolProposalDisposition::ControllerResult { result } = stale else {
            panic!("stale call executed");
        };
        assert_eq!(result["error_code"], "tool_schema_not_loaded");
        assert_eq!(
            surface
                .single_tool_slot
                .as_ref()
                .unwrap()
                .selected
                .as_ref()
                .unwrap()
                .as_str(),
            "process.run"
        );
    }

    #[test]
    fn single_slot_native_history_remains_renderable_after_switching_operations() {
        let (catalog, mut surface, focus) = fixture();
        search(&mut surface, "goal.status");
        search(&mut surface, "file.read");
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|n| n.as_str() == "goal.status")
        );
        let names = surface.historical_tool_names();
        assert!(names.iter().any(|n| n == "goal.status"));
        assert!(names.iter().any(|n| n == "goal"));
        let restored = CumulativeModelToolSurface::restore(
            &catalog,
            surface.scope.clone(),
            &focus,
            &surface.state(),
        )
        .unwrap();
        assert_eq!(restored.historical_tool_names(), names);
        assert_eq!(restored.selected_tools(), surface.selected_tools());
    }

    #[test]
    #[ignore = "run in a fresh process with LOCAL_AI_TOOL_SCHEMA_MODE=single"]
    fn single_slot_plan_descriptions_keep_the_current_optional_workflow() {
        assert_eq!(
            local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SCHEMA_MODE").as_deref(),
            Ok("single")
        );
        let (catalog, mut surface, _) = fixture();
        let current =
            crate::model_tool_definitions::selected_model_tools(&catalog, &surface.available_tools()).unwrap();
        for name in [PLAN_SET_TOOL, PLAN_UPDATE_TOOL, PLAN_READ_TOOL] {
            search(&mut surface, name);
            let focused =
                crate::model_tool_definitions::selected_model_tools(&catalog, &surface.selected_tools()).unwrap();
            let a = current.iter().find(|d| d.name == name).unwrap();
            let b = focused.iter().find(|d| d.name == name).unwrap();
            assert_eq!(
                a, b,
                "Visibility must preserve meaning and argument schema: {name}"
            );
            assert!(b.description.contains("optional"));
        }
    }

    struct Selector {
        calls: usize,
        fail: bool,
    }

    impl CumulativeSemanticToolSelector for Selector {
        fn select_tool(
            &mut self,
            _: u64,
            _: &str,
            candidates: &[CumulativeSemanticToolCandidate],
            _: i64,
        ) -> Result<Option<CumulativeSemanticToolSelection>, String> {
            self.calls += 1;
            if self.fail {
                return Err("retained helper failure".into());
            }
            let tool = ToolName::parse("goal.resume_after").unwrap();
            assert!(candidates.iter().any(|c| c.name == tool));
            Ok(Some(CumulativeSemanticToolSelection {
                tool,
                additional_tools: Vec::new(),
                evidence_sha256: Sha256Digest::hash(b"component selector evidence"),
            }))
        }
    }

    #[test]
    fn single_slot_initial_helper_can_find_native_controls_and_does_not_replace_a_selection() {
        let (_, mut surface, _) = fixture();
        let mut selector = Selector {
            calls: 0,
            fail: false,
        };
        surface
            .prepare_automatic_discovery("goal", &mut selector, 1)
            .unwrap();
        assert_eq!(selector.calls, 1);
        assert_eq!(
            surface.automatic_discovery().unwrap().result["semantic_router"]["mode"],
            "small_model"
        );
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|n| n.as_str() == "goal.resume_after")
        );
        surface
            .prepare_automatic_discovery("read a source file", &mut selector, 2)
            .unwrap();
        assert_eq!(
            selector.calls, 1,
            "A selected operation is reused until an explicit replacement"
        );
    }

    #[test]
    fn single_slot_helper_failure_keeps_manual_discovery_and_reports_lexical_fallback() {
        let (_, mut surface, _) = fixture();
        let mut selector = Selector {
            calls: 0,
            fail: true,
        };
        surface
            .prepare_automatic_discovery("goal", &mut selector, 1)
            .unwrap();
        let result = &surface.automatic_discovery().unwrap().result;
        assert_eq!(result["status"], "passed");
        assert_eq!(result["semantic_router"]["mode"], "lexical");
        assert_eq!(
            result["semantic_router"]["helper_failure"],
            "retained helper failure"
        );
        assert_eq!(
            search(&mut surface, "file.read")["activated_tools"],
            json!(["file.read"])
        );
    }

    #[test]
    fn single_slot_unknown_search_preserves_current_tool_and_legacy_surface() {
        let (_catalog, mut surface, _) = fixture();
        search(&mut surface, "file.read");
        let before = surface.selected_tools();
        let value = search(&mut surface, "zzqxvnnn");
        assert_eq!(value["activated_tools"], json!([]));
        assert_eq!(surface.selected_tools(), before);
        surface.single_tool_slot = None;
        assert!(surface.selected_tools().len() > before.len());
    }

    #[test]
    fn single_slot_projects_only_discovery_and_one_valid_exact_schema() {
        let (catalog, mut surface, _) = fixture();
        let names = surface
            .single_discovery_index()
            .unwrap()
            .registrations()
            .into_iter()
            .map(|registration| registration.descriptor.name)
            .collect::<Vec<_>>();
        for name in names {
            search(&mut surface, name.as_str());
            let definitions = surface
                .selected_tools()
                .iter()
                .map(|name| {
                    crate::model_tool_definitions::catalog_control_definition(name.as_str()).unwrap_or_else(
                        || {
                            catalog
                                .catalog()
                                .tool_definition(catalog.catalog().revision(), name)
                                .unwrap()
                        },
                    )
                })
                .collect::<Vec<_>>();
            let projected = local_ai_core::tool_interface::project(&definitions).unwrap();
            // Historical single-slot catalogs retain process.run for replay,
            // but the current model interface deliberately hides that retired
            // standalone tool in favor of process.job(action=run).
            if name.as_str() == "process.run" {
                assert_eq!(projected.len(), 1, "{name}");
                assert!(projected.iter().all(|definition| definition.name != "process.run"));
            } else {
                assert_eq!(projected.len(), 2, "{name}");
            }
            for definition in projected {
                local_ai_core::ToolSchemaValidator::compile(
                    &definition.input_schema,
                    ToolSchemaLimits::default(),
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn single_slot_rejects_forged_hidden_or_unknown_restart_selection() {
        let (catalog, surface, focus) = fixture();
        for raw in [
            "workspace.candidate.promote",
            "unknown.tool",
            "catalog.search",
        ] {
            let mut state = surface.state();
            state.single_tool_slot.as_mut().unwrap().selected = Some(ToolName::parse(raw).unwrap());
            assert!(
                CumulativeModelToolSurface::restore(
                    &catalog,
                    surface.scope.clone(),
                    &focus,
                    &state
                )
                .is_err(),
                "{raw}"
            );
        }
    }
}
