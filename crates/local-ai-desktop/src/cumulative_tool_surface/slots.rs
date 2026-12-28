//! Durable model-selected slots. Loading exposes schemas; it executes no work.
use super::*;
use super::requested::SuccessUnloadPolicyBehavior;
use local_ai_core::ToolDefinition;

pub use crate::tool_surface_config::configured_capacity as configured_capacity;
pub fn definition(capacity: usize) -> ToolDefinition { definition_with_policy(capacity, false) }
pub fn definition_with_policy(capacity: usize, automatic_lru: bool) -> ToolDefinition {
    let mut d=base_definition(capacity);
    if automatic_lru { d.description=d.description.replace("When full, provide replace:[old_tool_name] in the order of new execution tools.","When full, omit replace to automatically evict the least recently used tool. Tools requested in this batch are protected. You may still provide replace to choose explicitly. Eviction removes only schemas; jobs, sessions, drafts and results remain intact."); }
    // Fresh schemas advertise names only. The executor still accepts retained
    // numeric selectors for historical calls; internal slot identity is unchanged.
    d.input_schema["properties"]["replace"]["items"]=json!({"type":"string","minLength":1});
    d
}
fn base_definition(capacity: usize) -> ToolDefinition {
    ToolDefinition{name:CATALOG_LOAD_TOOL.into(),description:format!("Load or switch tool definitions; this does not execute a tool. Use name=TOOL for one tool or names=[...] for up to {capacity} tools; never supply both. Call an already-loaded tool directly; reloading it is unnecessary and does not refresh its usage recency. New tools fill free capacity. When full, provide replace:[old_tool_name] in the order of new execution tools. A replacement unloads only the old definition; other loaded tools and all jobs, sessions, drafts and results remain intact. The response shows replaced:[{{old:OLD,new:NEW}}] and loaded_tool_slots.loaded with the updated tool names. Call the newly loaded tool with its returned schema on the next step. Explicit replacements use existing tool names. Core controls do not consume execution capacity. artifact.import/download unload themselves after success."),input_schema:json!({"type":"object","additionalProperties":false,"properties":{"name":{"type":"string","minLength":1,"maxLength":128},"names":{"type":"array","minItems":1,"maxItems":capacity,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":128}},"replace":{"type":"array","maxItems":capacity,"items":{"oneOf":[{"type":"string","minLength":1},{"type":"integer","minimum":1,"maximum":capacity},{"type":"object","additionalProperties":false,"properties":{"slot":{"type":"integer","minimum":1,"maximum":capacity},"name":{"type":"string","minLength":1}},"required":["slot","name"]}]}},"catalog_revision":{"type":"integer","minimum":1}},"oneOf":[{"required":["name"],"not":{"required":["names"]}},{"required":["names"],"not":{"required":["name"]}}]})}
}
impl CumulativeModelToolSurface {
    pub(super) fn retention_guidance(&self)->&'static str {
        self.requested_tool_schemas.as_ref().and_then(|p|p.success_unload_policy).map(|p|p.guidance()).unwrap_or("Execution tools remain loaded until explicitly replaced; artifact.import/download unload after success. Repeated use needs no reload.")
    }
    pub fn loaded_slot_status(&self) -> Option<Value> {
        let p = self.requested_tool_schemas.as_ref()?;
        let capacity = p.slot_capacity?;
        let mut view =
            json!({"capacity":capacity,"auto_load_on_miss":p.auto_load_on_miss,"on_unloaded_call":if p.auto_load_on_miss {"Known available execution tools auto-load only. No action runs; retry directly using the schema in the next request. The response identifies any old/new replacements and all loaded names."} else {"Use catalog.load before calling an unloaded tool."},"retention":self.retention_guidance(),"loaded":p.slots.iter().flatten().map(ToolName::as_str).collect::<Vec<_>>(),"replacement":if p.automatic_lru {"When full, catalog.load(name=NEW) automatically replaces the least recently used tool. Explicit replace remains optional. Tool resources and results are preserved."} else {"Use catalog.load(name=NEW,replace=[OLD_NAME]); other slots remain loaded. Core controls are separate."}});
        if p.auto_execute_on_load {
            view["auto_execute_on_load"] = json!(true);
            view["replacement"] = json!("Calling a new available tool automatically replaces the least recently used definition when full. last_automatic_load shows old/new names; loaded lists current tools. Jobs, sessions, drafts and results remain intact.");
            view["on_unloaded_call"] = json!(super::autoload::GUIDANCE);
            if let Some(change) = &p.last_automatic_load {
                view["last_automatic_load"] = change.clone();
            }
        }
        Some(view)
    }
    pub(super) fn load_slots(
        &mut self,
        call: &ToolCallProposal,
    ) -> Result<CumulativeToolProposalDisposition, CumulativeToolSurfaceError> {
        let fail = |message: &str| CumulativeToolProposalDisposition::ControllerResult {
            result: json!({"status":"failed","error_code":"invalid_slot_load","recoverable":true,"message":message,"execution_state":"not_executed"}),
        };
        let Some(current) = self.requested_tool_schemas.as_ref() else {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        };
        let Some(capacity) = current.slot_capacity else {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        };
        if !matches!(call.arguments.as_object(),Some(o) if o.keys().all(|k|matches!(k.as_str(),"name"|"names"|"replace"|"catalog_revision")))
        {
            return Ok(fail("Use name or names, plus optional replace."));
        }
        let names: Vec<String> = match (call.arguments.get("name"), call.arguments.get("names")) {
            (Some(Value::String(n)), None) => vec![n.clone()],
            (None, Some(Value::Array(a)))
                if !a.is_empty() && a.len() <= capacity && a.iter().all(Value::is_string) =>
            {
                a.iter().map(|v| v.as_str().unwrap().to_owned()).collect()
            }
            _ => {
                return Ok(fail(
                    "Provide exactly one of name:string or names:[exact tool names].",
                ))
            }
        };
        let mut unique = BTreeSet::new();
        let mut parsed = Vec::new();
        for raw in names {
            let Ok(name) = ToolName::parse(&raw) else {
                return Ok(fail("Invalid exact tool name."));
            };
            if !unique.insert(name.clone()) {
                return Ok(fail("A tool name is duplicated in this request. No selection changed."));
            }
            if let Some(feedback) = self.unavailable_resource_feedback(&raw) {
                return Ok(feedback);
            }
            if self.single_definition(&name).is_none() {
                return Ok(fail("A name is duplicated, unavailable or has an unmet prerequisite. No selection changed."));
            }
            parsed.push(name);
        }
        let replace = match call.arguments.get("replace") {
            None => Vec::new(),
            Some(Value::Array(v)) => v.clone(),
            _ => {
                return Ok(fail(
                    "replace must be an array of currently loaded tool names.",
                ))
            }
        };
        let already_available = self.selected_tools();
        if parsed
            .iter()
            .any(|name| name.as_str().starts_with("catalog.") && !already_available.contains(name))
        {
            return Ok(fail("Discovery controls retain their configured availability; they are not execution slots."));
        }
        let mut pending = current.clone();
        if pending.slots.is_empty() {
            pending.slots = vec![None; capacity];
        }
        let new: Vec<_> = parsed
            .iter()
            .filter(|n| {
                !is_controller_tool(n.as_str()) && !self.direct_simple_tool(n.as_str())
                    && !pending.slots.iter().any(|s| s.as_ref() == Some(n))
            })
            .cloned()
            .collect();
        if !replace.is_empty() && new.is_empty() && parsed.iter().all(|n|crate::cumulative_goal_control::is_goal_control(n.as_str())) {
            return Ok(fail("Goal controls occupy no execution slot. Call the available goal control directly; omit replace and catalog.load. Execution tools are unchanged."));
        }
        if !replace.is_empty() && replace.len() != new.len() {
            return Ok(fail("replace must select one slot for each newly loaded execution tool; omit it for an already-loaded tool."));
        }
        let mut selected = BTreeSet::new();
        let mut evicted = Vec::new();
        let mut replaced = Vec::new();
        for (i, name) in new.iter().enumerate() {
            let slot = if replace.is_empty() {
                pending.slots.iter().position(Option::is_none).or_else(|| {
                    if !pending.automatic_lru { return None; }
                    pending.slots.iter().enumerate()
                        .filter(|(i,s)| !selected.contains(i) && s.as_ref().is_some_and(|n| !parsed.contains(n)))
                        .min_by_key(|(i,s)| (pending.slot_recency.iter().position(|n|Some(n)==s.as_ref()).map_or(0,|r|r+1),*i))
                        .map(|(i,_)| i)
                })
            } else {
                let v = &replace[i];
                if let Some(o) = v.as_object() {
                    if o.len() != 2
                        || !o.contains_key("slot")
                        || !o.get("name").is_some_and(Value::is_string)
                    {
                        return Ok(fail(
                            "A guarded replacement requires exactly slot and name.",
                        ));
                    }
                }
                if let Some(old) = v.as_str() {
                    pending
                        .slots
                        .iter()
                        .position(|s| s.as_ref().is_some_and(|n| n.as_str() == old))
                } else {
                    let id = v.as_u64().or_else(|| v.get("slot").and_then(Value::as_u64));
                    id.and_then(|id| usize::try_from(id).ok())
                        .filter(|id| (1..=capacity).contains(id))
                        .and_then(|id| {
                            if let Some(expected) = v.get("name").and_then(Value::as_str) {
                                if pending.slots[id - 1].as_ref().map(ToolName::as_str)
                                    != Some(expected)
                                {
                                    return None;
                                }
                            }
                            Some(id - 1)
                        })
                }
            };
            let Some(slot) = slot else {
                return Ok(fail("No free capacity or matching replacement. Check loaded_tool_slots.loaded; explicitly replace a loaded tool name."));
            };
            if !selected.insert(slot) {
                return Ok(fail(
                    "Replacement slots must be distinct. No selection changed.",
                ));
            }
            if let Some(old)=pending.slots[slot].as_ref() { evicted.push(json!({"tool":old})); replaced.push(json!({"old":old,"new":name})); }
            pending.slots[slot] = Some(name.clone());
            if pending.automatic_lru {
                pending.slot_recency.retain(|n| n!=name && pending.slots.iter().any(|s| s.as_ref()==Some(n)));
                pending.slot_recency.push(name.clone());
            }
        }
        // All names/targets validated before any runtime catalog load. Runtime
        // loads affect cache metadata only; the visible set commits at the end.
        for name in &parsed {
            if !is_controller_tool(name.as_str()) {
                let result = self.environment.execute(
                    &ToolCallProposal {
                        call_id: MessageId::new(),
                        name: CATALOG_LOAD_TOOL.into(),
                        arguments: json!({"name":name}),
                    },
                    &mut || false,
                )?;
                if result["status"] != "passed" {
                    return Ok(fail(
                        "Catalog load failed; the callable slot selection was not changed.",
                    ));
                }
            }
        }
        let old_names: Vec<_> = pending
            .active
            .iter()
            .filter(|n| !is_controller_tool(n.as_str()) && !self.direct_simple_tool(n.as_str()))
            .cloned()
            .collect();
        pending.active.retain(|n| is_controller_tool(n.as_str()));
        for name in parsed
            .iter()
            .filter(|n| is_controller_tool(n.as_str()) && !n.as_str().starts_with("catalog."))
        {
            if !pending.active.contains(name) {
                pending.active.push(name.clone());
            }
        }
        pending
            .active
            .extend(pending.slots.iter().flatten().cloned());
        pending.automatic.retain(|n| pending.active.contains(n));
        if old_names.iter().any(|n| {
            matches!(n.as_str(), "file.read" | "file.patch") && !pending.active.contains(n)
        }) {
            pending.read_patch_session = false;
            pending.paged_file_read = false;
        }
        if !pending
            .active
            .iter()
            .any(|n| n.as_str() == "browser.action")
        {
            pending.browser_session = false;
        }
        self.requested_tool_schemas = Some(pending);
        self.automatic_discovery = None;
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.clear_routed_route();
        let mut result = json!({"status":"passed","loaded":parsed,"evicted":evicted,"replaced":replaced,"loaded_tool_slots":self.loaded_slot_status(),"effective_next_turn":true,"execution_state":"not_executed","instruction":self.retention_guidance()});
        let resources = parsed.iter().filter_map(|name| self.browser_resource_status(name.as_str())
            .map(|status|(name.to_string(),status))).collect::<serde_json::Map<_,_>>();
        if !resources.is_empty() { result["resources"] = Value::Object(resources); }
        Ok(CumulativeToolProposalDisposition::ControllerResult {result})
    }
}
