//! Owner comparison: fixed common contracts, additive uncommon help per compaction.
use super::CumulativeModelToolSurface;

pub use crate::tool_surface_config::permanent_enabled as enabled;

pub const RESEARCH_OPERATIONS: &[&str] = &["search_web","open_web","search_sources","list_sources","read_source","search_source","semantic_source","outline_source","continue_source","search_youtube","open_youtube"];
pub const EXPLORE_TOOL: &str = "catalog.explore";
const EXPLORE_REPLY_GUIDANCE: &str =
    "Detailed guidance appears on the next turn and stays available until compaction.";

pub const PERMANENT: &[&str] = &[
    "file.read", "file.write", "file.patch", "process.run", "process.job", "communication.send",
    "research.select", "goal.status", "goal.update",
    "goal.pause", "goal.resume", "goal.resume_after", "goal.finish", "goal.cancel",
    "artifact.download", "artifact.import", "project.map", "project.instructions",
    "project.instruction", "memory.personal", "memory.knowledge",
    "browser.session.start", "browser.navigate", "browser.capture",
    "browser.session.close",
];

pub const GUIDANCE: &str = "Never guess tool field names, types or required arguments. If a tool schema or its usage is unclear, call catalog.explore(name=EXACT_NAME) before using it. Call exactly one tool per response and wait for its receipt before the next call. Common file.read/file.write/file.patch, process.run/process.job and core research.select usage guides are supplied directly, together with the listed simple memory/goal/artifact/project/browser controls. Call familiar tools directly with their schemas. Instant tools such as communication.send already include their full guidance and argument schema. Call them directly; catalog.explore is not required. The grounded-research skill supplies research.notes instructions. For another tool's full usage guide, call catalog.explore(name=EXACT_NAME) or catalog.explore(names=[...]). For research.select only, operations=[OP,...] requests selected detailed operation guides; omission requests all. It executes nothing, replaces nothing and uses no slots. Explored guides stay across ordinary turns, calls and resource changes. A retained guide is not a live session/job: use current resource state for available IDs and prerequisites. Compaction clears only extra guidance; permanent guides, active notes, summary, files, jobs and sessions remain. Argument validation still applies. Read files explicitly when needed; compaction does not schedule file-content delivery.";

pub fn definition() -> local_ai_core::ToolDefinition {
    local_ai_core::ToolDefinition {name:EXPLORE_TOOL.into(),description:GUIDANCE.into(),
        input_schema:serde_json::json!({"type":"object","additionalProperties":false,
            "properties":{"operations":{"type":"array","minItems":1,"maxItems":11,"uniqueItems":true,"items":{"type":"string","enum":RESEARCH_OPERATIONS}},"name":{"type":"string","minLength":1,"maxLength":128,"description":"Catalog name such as file.write, or a displayed function family such as file. Family help covers its currently exposed actions."},
                "names":{"type":"array","minItems":1,"maxItems":32,"uniqueItems":true,
                    "items":{"type":"string","minLength":1,"maxLength":128}}},
            "oneOf":[{"required":["name"],"not":{"required":["names"]}},
                {"required":["names"],"not":{"required":["name"]}}]})}
}

impl CumulativeModelToolSurface {
    /// A projected function family is a presentation name, not a new catalog
    /// capability. Resolve only its already-selected, admitted native actions.
    fn guidance_members(&self, raw: &str) -> Option<Vec<super::ToolName>> {
        let name = super::ToolName::parse(raw.to_owned()).ok()?;
        if raw == "catalog" || raw.starts_with("catalog.") { return None; }
        if self.guidance_definition(&name).is_some() { return Some(vec![name]); }
        let members = self.single_selected_tools().into_iter().filter(|candidate| {
            local_ai_core::tool_interface::route(candidate.as_str())
                .is_some_and(|(family, _)| family == raw && candidate.as_str() != raw)
                && self.guidance_definition(candidate).is_some()
        }).collect::<Vec<_>>();
        (!members.is_empty()).then_some(members)
    }

    /// Only presentation bypasses temporary resource availability. Execution
    /// still uses single_definition, prerequisite checks and scoped admission.
    pub(super) fn guidance_definition(&self, name: &super::ToolName) -> Option<local_ai_core::ToolDefinition> {
        if crate::cumulative_planning_lock::is_planning(name.as_str())
            && (self.resource_availability.as_ref().is_some_and(|r|r.planning_tools_locked)
                || self.owner_monitored && crate::cumulative_planning_lock::enabled()) { return None; }
        // Goal controls describe lifecycle transitions, not retained usage help.
        // Keeping an inapplicable create control beside an active goal advertises
        // an impossible next action even though execution correctly rejects it.
        if crate::cumulative_goal_control::is_goal_control(name.as_str())
            && !self.resource_applicable(name)
        {
            return None;
        }
        if !self.permanent_guidance() || name.as_str()==EXPLORE_TOOL {
            return self.single_definition(name);
        }
        if matches!(name.as_str(),"file.list"|super::CATALOG_LOAD_TOOL) { return None; }
        if super::is_controller_tool(name.as_str()) {
            return crate::model_tool_definitions::catalog_control_definition(name.as_str());
        }
        let runtime=self.environment.runtime();
        runtime.model_tool_contract_admitted(name).then(||runtime.catalog
            .tool_definition(runtime.catalog.revision(),name).ok()).flatten()
    }

    pub(super) fn load_permanent_guidance(&mut self, call: &super::ToolCallProposal)
        -> Result<super::CumulativeToolProposalDisposition, super::CumulativeToolSurfaceError> {
        use super::{json, ToolName, CumulativeToolProposalDisposition};
        let feedback = |code: &str, detail: serde_json::Value| CumulativeToolProposalDisposition::ControllerResult {
            result: json!({"status":"failed","error_code":code,"detail":detail,
                "execution_state":"not_executed","recoverable":true,
                "instruction":"Use name=EXACT_NAME or names=[EXACT_NAME,...], not both. Exploration only adds guidance; prerequisites still apply. No guide changed and no action executed."})
        };
        let names = match (call.arguments.get("name"), call.arguments.get("names")) {
            (Some(serde_json::Value::String(name)), None) => vec![name.clone()],
            (None, Some(serde_json::Value::Array(names))) => {
                let Some(names) = names.iter().map(|v| v.as_str().map(str::to_owned)).collect::<Option<Vec<_>>>() else {
                    return Ok(feedback("exact_tool_names_required", json!(null)));
                };
                names
            }
            _ => return Ok(feedback("exact_tool_names_required", json!(null))),
        };
        if names.is_empty() || names.len() > 32
            || names.iter().collect::<std::collections::BTreeSet<_>>().len() != names.len()
            || call.arguments.as_object().is_none_or(|o| o.keys().any(|k| k != "name" && k != "names" && k != "operations")) {
            return Ok(feedback("invalid_help_request", json!(names)));
        }
        // Resolve all names before changing guidance. Displayed family names
        // must not imply that the corresponding callable function is absent.
        let mut parsed = Vec::new();
        for raw in &names {
            if ToolName::parse(raw.clone()).is_err() {
                return Ok(feedback("unknown_tool_name", json!(raw)));
            }
            let Some(members) = self.guidance_members(raw) else {
                return Ok(feedback("tool_unavailable_or_prerequisite_missing", json!(raw)));
            };
            for member in members { if !parsed.contains(&member) { parsed.push(member); } }
        }
        let research_requested = parsed.iter().any(|name|name.as_str()=="research.select");
        let research_operations = if let Some(value)=call.arguments.get("operations") {
            let Some(values)=value.as_array() else {return Ok(feedback("invalid_research_operations", json!(null)));};
            let Some(ops)=values.iter().map(|v|v.as_str().map(str::to_owned)).collect::<Option<Vec<_>>>() else {return Ok(feedback("invalid_research_operations",json!(null)));};
            if parsed.len()!=1 || !research_requested || ops.is_empty() || ops.len()>RESEARCH_OPERATIONS.len()
                || ops.iter().any(|op|!RESEARCH_OPERATIONS.contains(&op.as_str()))
                || ops.iter().collect::<std::collections::BTreeSet<_>>().len()!=ops.len() {
                return Ok(feedback("invalid_research_operations",json!("operations applies only to name=research.select")));
            }
            ops
        } else if research_requested {RESEARCH_OPERATIONS.iter().map(|s|(*s).to_owned()).collect()} else {Vec::new()};
        for name in &parsed {
            if self.single_definition(name).is_some() { self.focus_requested_tool(name)?; }
            else {
                let pending=self.requested_tool_schemas.as_mut().expect("permanent help state");
                if !pending.active.contains(name) { pending.active.push(name.clone()); }
            }
        }
        // Exploration records presentation intent even for already-callable
        // controls. It never changes execution permissions or replaces guides.
        {
            let pending=self.requested_tool_schemas.as_mut().expect("permanent guidance state");
            for name in &parsed {if !pending.active.contains(name) {pending.active.push(name.clone());}}
        }
        if research_requested {
            let pending=self.requested_tool_schemas.as_mut().expect("permanent guidance state");
            for op in &research_operations {if !pending.research_guidance_operations.contains(op) {pending.research_guidance_operations.push(op.clone());}}
            let name=ToolName::parse("research.select").expect("research tool");
            if !pending.active.contains(&name) {pending.active.push(name);}
        }
        self.automatic_discovery = None;
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.clear_routed_route();
        let mut result = json!({
            "status":"passed","explored":names,"execution_state":"not_executed",
            "schema_lifetime":"until_compaction","effective_next_turn":true,
            "available_tool_names":self.single_selected_tools(),"research_operations":research_operations,
            "instruction":EXPLORE_REPLY_GUIDANCE
        });
        let resolved = parsed.iter().map(|name|name.as_str()).collect::<Vec<_>>();
        if names.iter().map(String::as_str).collect::<Vec<_>>() != resolved {
            result["guidance_tools"] = json!(resolved);
        }
        Ok(CumulativeToolProposalDisposition::ControllerResult { result })
    }

    pub fn extra_guidance_tools(&self) -> Vec<String> {
        self.requested_tool_schemas.as_ref().filter(|p|p.permanent_guidance)
            .map(|p|p.active.iter().map(|name|name.as_str().to_owned()).collect()).unwrap_or_default()
    }

    pub fn research_guidance_operations(&self) -> Vec<String> {
        self.requested_tool_schemas.as_ref().filter(|p|p.permanent_guidance)
            .map(|p|p.research_guidance_operations.clone()).unwrap_or_default()
    }

    pub fn permanent_guidance(&self) -> bool {
        self.requested_tool_schemas.as_ref().is_some_and(|p| p.permanent_guidance)
    }

    #[cfg(test)]
    pub fn bind_guidance_compaction(&mut self, through: Option<u64>) {
        self.bind_guidance_compaction_preserving(through, &[]);
    }

    pub fn bind_guidance_compaction_preserving(&mut self, through: Option<u64>, pending_delivery: &[super::ToolName]) {
        let Some(p) = self.requested_tool_schemas.as_mut().filter(|p| p.permanent_guidance) else { return; };
        // Content edits to an existing checkpoint do not create a new epoch.
        // Only advancing the durable covered-message frontier clears help.
        if through > p.guidance_compacted_through {
            // A just-settled exploration promises its guide in the next
            // request. Preserve only those already-qualified active names;
            // all other extra guidance keeps its normal compaction lifetime.
            p.active.retain(|name| pending_delivery.contains(name));
            if !pending_delivery.iter().any(|name|name.as_str()=="research.select") {p.research_guidance_operations.clear();}
            p.automatic.clear();
            p.read_patch_session = false;
            p.paged_file_read = false;
            p.browser_session = false;
            self.automatic_discovery = None;
            self.post_discovery_tool = None;
            self.post_discovery_allows_load = false;
        }
        if through > p.guidance_compacted_through { p.guidance_compacted_through = through; }
    }
}
