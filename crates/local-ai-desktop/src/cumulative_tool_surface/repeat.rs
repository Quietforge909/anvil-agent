//! Advisory only: never changes schemas, discovery, admission, or execution.
pub use crate::tool_surface_state::RepeatedAction;
use super::*;
use local_ai_memory::{ContextItem, ContextItemClass};


#[cfg(test)]
mod tests {
    use super::*;
    use crate::cumulative_catalog::full_catalog_stress_fixture;

    #[test]
    fn identical_action_reminder_is_advisory_durable_and_resets() {
        let catalog = full_catalog_stress_fixture();
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"repeat"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "full platform".into(),
        };
        let mut surface =
            CumulativeModelToolSurface::open(&catalog, scope.clone(), &focus).unwrap();
        surface.bind_owner_monitoring(true);
        let tools = surface.selected_tools();
        let mut call = ToolCallProposal {
            call_id: MessageId::new(),
            name: "skill".into(),
            arguments: json!({"operation":"status","nested":{"b":2,"a":1}}),
        };
        surface.observe_model_action(&call).unwrap();
        assert!(surface.repeated_action_context().is_none());
        surface.observe_model_action(&call).unwrap(); // dispatch recovery, not another decision
        assert_eq!(
            surface.repeated_action.as_ref().unwrap().consecutive_calls,
            1
        );
        call.call_id = MessageId::new();
        call.arguments =
            serde_json::from_str(r#"{"nested":{"a":1,"b":2},"operation":"status"}"#).unwrap();
        surface.observe_model_action(&call).unwrap();
        let reminder = surface.repeated_action_context().unwrap();
        let value: Value = serde_json::from_str(&reminder.content).unwrap();
        assert_eq!(value["consecutive_identical_calls"], 2);
        assert_eq!(
            surface.selected_tools(),
            tools,
            "advisory must not change tool availability"
        );
        let saved = serde_json::to_vec(&surface.state()).unwrap();
        let state = serde_json::from_slice(&saved).unwrap();
        let mut surface =
            CumulativeModelToolSurface::restore(&catalog, scope, &focus, &state).unwrap();
        assert_eq!(surface.repeated_action_context().unwrap(), reminder);
        call.call_id = MessageId::new();
        surface.observe_model_action(&call).unwrap();
        assert_eq!(
            surface.repeated_action.as_ref().unwrap().consecutive_calls,
            3
        );
        call.call_id = MessageId::new();
        call.arguments = json!({"operation":"load"});
        surface.observe_model_action(&call).unwrap();
        assert!(
            surface.repeated_action_context().is_none(),
            "different arguments reset immediately"
        );
        call.call_id = MessageId::new();
        surface.observe_model_action(&call).unwrap();
        assert!(surface.repeated_action_context().is_some());
        // Rejected argument objects use the same advisory tracker;
        // no successful execution is needed to notice an identical decision.
        for tool in ["file.write"] {
            for n in 1..=2 {
                call.call_id = MessageId::new();
                call.name = tool.into();
                call.arguments = json!({"intentionally_invalid_argument":true});
                surface.observe_model_action(&call).unwrap();
                assert_eq!(surface.repeated_action_context().is_some(), n >= 2);
            }
        }
        call.call_id = MessageId::new();
        call.name = "catalog.load".into();
        surface.observe_model_action(&call).unwrap();
        assert!(
            surface.repeated_action_context().is_none(),
            "different tool resets immediately"
        );
        assert_eq!(surface.selected_tools(), tools);
        // Historical state omits this field, preserving its serialized integrity.
        surface.repeated_action = None;
        assert!(
            serde_json::to_value(surface.state())
                .unwrap()
                .get("repeated_action")
                .is_none()
        );
    }
}

impl CumulativeModelToolSurface {
    /// Called on the model proposal before validation and platform-owned injection.
    /// A replay of the same call is not a second model decision.
    pub fn observe_model_action(
        &mut self,
        call: &ToolCallProposal,
    ) -> Result<(), serde_json::Error> {
        if !self.owner_monitored {
            return Ok(());
        }
        if self
            .repeated_action
            .as_ref()
            .is_some_and(|last| last.last_call_id == call.call_id)
        {
            return Ok(());
        }
        fn canonical(value: &mut Value) {
            match value {
                Value::Object(map) => {
                    map.sort_keys();
                    for value in map.values_mut() {
                        canonical(value);
                    }
                }
                Value::Array(values) => values.iter_mut().for_each(canonical),
                _ => {}
            }
        }
        let mut arguments = call.arguments.clone();
        canonical(&mut arguments);
        let arguments_sha256 = Sha256Digest::hash(&serde_json::to_vec(&arguments)?);
        let consecutive_calls = self
            .repeated_action
            .as_ref()
            .filter(|last| last.tool == call.name && last.arguments_sha256 == arguments_sha256)
            .map_or(1, |last| last.consecutive_calls.saturating_add(1));
        self.repeated_action = Some(RepeatedAction {
            tool: call.name.clone(),
            arguments_sha256,
            last_call_id: call.call_id,
            consecutive_calls,
        });
        Ok(())
    }

    pub fn repeated_action_context(&self) -> Option<ContextItem> {
        let last = self
            .repeated_action
            .as_ref()
            .filter(|last| self.owner_monitored && last.consecutive_calls >= 2)?;
        Some(ContextItem::new(
            "platform:repeated-action", ContextItemClass::ActiveExecutionState,
            json!({"tool":last.tool,"consecutive_identical_calls":last.consecutive_calls,
                "arguments_sha256":last.arguments_sha256,
                "instruction":"You submitted this identical tool and arguments consecutively the number of times shown. Review the results before repeating. You may change arguments, use another loaded tool, or load a known tool with catalog.load. Legitimate retries and polling remain allowed. This reminder does not prove an action executed or failed."}).to_string(),
            vec![format!("model-action:{}",last.last_call_id)],
        ))
    }
}
