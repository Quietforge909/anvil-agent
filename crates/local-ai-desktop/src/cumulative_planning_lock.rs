//! Owner lock for optional model-facing planning; retained stores/replay stay intact.
use serde_json::Value;

pub fn enabled() -> bool {
    if crate::native_session_policy::current().is_some() { return true; }
    match std::env::var("LOCAL_AI_PLANNING_TOOLS_LOCKED").as_deref() {
        Ok("1") => true,
        Ok("0") => false,
        _ => std::env::var("LOCAL_AI_OWNER_MONITORED").as_deref() == Ok("1")
            || crate::tool_surface_config::permanent_enabled(),
    }
}

pub fn is_planning(name: &str) -> bool {
    local_ai_core::tool_owned_state::is_optional_planning_tool(name)
}

pub fn hide_planning_fields(value: &mut Value) {
    if let Some(object) = value.as_object_mut() {
        for key in ["plan_control", "plan_read_control", "planning_memory", "planning_memory_evidence_sha256"] {
            object.remove(key);
        }
        if let Some(capsule) = object.get_mut("work_capsule") { hide_planning_fields(capsule); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locked_context_keeps_task_and_memory_without_optional_plan_hints() {
        let mut value=serde_json::json!({"plan_read_control":"read empty plan", "work_capsule":{
            "plan_control":"plan.update", "planning_memory":{"steps":[]}, "planning_memory_evidence_sha256":"old",
            "objective":"owner request", "next_action":"read source", "checklist":{"open":2}, "active_notes":"correction"}});
        hide_planning_fields(&mut value);
        assert!(value.get("plan_read_control").is_none());
        assert!(value["work_capsule"].get("planning_memory").is_none());
        assert_eq!(value["work_capsule"]["next_action"],"read source");
        assert_eq!(value["work_capsule"]["active_notes"],"correction");
        assert_eq!(value["work_capsule"]["checklist"]["open"],2);
    }
}
