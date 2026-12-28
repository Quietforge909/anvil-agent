//! Direct calls load a qualified schema, then use the unchanged action pipeline.
use super::*;

pub(super) const GUIDANCE: &str = " You may call a registered available execution tool directly even when its definition is not loaded. The platform loads it, replaces the least recently used definition when full, then validates and executes this same call through the normal scoped tool path. Invalid arguments do not execute; inspect the feedback and newly loaded schema before retrying. If you need to inspect arguments first, catalog.load(name=NAME) is optional and loads the schema without executing the tool. last_automatic_load reports old/new names and the original call ID; it records loading, not action success. Jobs, sessions, drafts and results survive definition replacement.";

impl CumulativeModelToolSurface {
    pub(super) fn browser_resource_status(&self, name: &str) -> Option<Value> {
        if !name.starts_with("browser.") { return None; }
        let resources = self.resource_availability.as_ref()?;
        let ids = resources.allowed_targets.get(name)?.get("browser_session_id")?;
        let handles = ids.iter().map(|id| resources.short_handles.iter()
            .find(|(handle, value)| handle.starts_with('b') && *value == id)
            .map_or_else(||id.clone(), |(handle, _)|handle.clone())).collect::<Vec<_>>();
        Some(json!({"available":resources.allows(name), "session_ids":handles}))
    }

    /// A missing live resource is different from a missing schema. Loading
    /// cannot create that resource; give the observed prerequisite directly.
    pub(super) fn unavailable_resource_feedback(&self, name: &str) -> Option<CumulativeToolProposalDisposition> {
        let reason = self.resource_availability.as_ref()?.unavailable_tools.get(name)?;
        let mut result = json!({
            "status":"failed", "error_code":"tool_prerequisite_unavailable",
            "recoverable":true, "tool":name, "message":reason,
            "execution_state":"not_executed",
            "available":false,
            "instruction":if name == "browser.action" {
                "No selection changed and no action executed. There is no usable browser session in the current resource state. Start one with browser.session.start({}), then use the returned session handle. Loading a schema cannot restore an absent session."
            } else {
                "No selection changed and no action executed. Satisfy the reported resource prerequisite before retrying; loading a schema cannot create the missing resource."
            }
        });
        if name.starts_with("browser.") { result["session_ids"] = json!([]); }
        Some(CumulativeToolProposalDisposition::ControllerResult { result })
    }

    pub(super) fn unavailable_browser_target_feedback(&self, call: &ToolCallProposal) -> Option<CumulativeToolProposalDisposition> {
        if !self.owner_monitored || call.name != "browser.action" { return None; }
        let resources = self.resource_availability.as_ref()?;
        if !resources.allows(&call.name) { return self.unavailable_resource_feedback(&call.name); }
        let ids = resources.allowed_targets.get(&call.name)?.get("browser_session_id")?;
        let requested = call.arguments.get("browser_session_id")?.as_str()?;
        let resolved = resources.short_handles.get(requested).map_or(requested, String::as_str);
        if ids.iter().any(|id|id == resolved) { return None; }
        let mut result = self.browser_resource_status(&call.name)?;
        result["status"] = json!("failed");
        result["error_code"] = json!("browser_session_unavailable");
        result["tool"] = json!(call.name);
        result["requested_session_id"] = json!(requested);
        result["recoverable"] = json!(true);
        result["execution_state"] = json!("not_executed");
        result["instruction"] = json!("The requested session is not available. Use a current session_ids handle, or start a new browser session. No action executed and no session was substituted.");
        Some(CumulativeToolProposalDisposition::ControllerResult {result})
    }

    pub(super) fn optional_schema_loading(&self) -> bool {
        self.requested_tool_schemas.as_ref().is_some_and(|p|p.optional_schema_loading)
    }
    pub(super) fn auto_execute_on_load(&self) -> bool {
        self.owner_monitored && self.requested_tool_schemas.as_ref()
            .is_some_and(|p| p.auto_execute_on_load && p.auto_load_on_miss
                && p.automatic_lru && p.direct_name_loading && p.slot_capacity.is_some())
    }

    pub(super) fn loaded_action_proposal(
        &mut self,
        call: &ToolCallProposal,
        load: &Value,
    ) -> Result<CumulativeToolProposalDisposition, CumulativeToolSurfaceError> {
        let name = ToolName::parse(&call.name)
            .map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
        if !self.auto_execute_on_load() || !self.requested_contains(&call.name)
            || self.single_definition(&name).is_none() || is_controller_tool(&call.name)
        {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        self.requested_tool_schemas.as_mut().expect("validated schema mode")
            .last_automatic_load = Some(json!({
                "call_id": call.call_id, "tool": call.name,
                "replaced": load["replaced"], "loaded": load["loaded_tool_slots"]["loaded"],
                "meaning": "Definition transition only; consult the action result for execution outcome."
            }));
        self.focus_requested_tool(&name)?;
        Ok(CumulativeToolProposalDisposition::ActionProposal {
            proposal: CumulativeDiscoveredToolProposal {
                call_id: call.call_id,
                catalog_revision: self.environment.runtime().catalog.revision(),
                name,
                arguments: call.arguments.clone(),
            },
        })
    }
}
