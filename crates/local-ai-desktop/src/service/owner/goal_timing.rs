//! Read-only goal clock projection. Reading a chat never advances a clock.
use super::OwnerApi;
use crate::{
    cumulative_goal_control::{GoalRecord, GoalState},
    native_chat_dispatch::ThreadState,
    native_chat_worker::NativeWorkerPhase,
    owner_ui_registry::ChatRecord,
};
use serde_json::{Value, json};
use std::path::Path;

impl OwnerApi {
    pub(super) fn apply_goal_timing(&self, chat: &ChatRecord, core: &Path, result: &mut Value) {
        let Ok(goal) = serde_json::from_value::<GoalRecord>(result["durable_goal"].clone()) else {
            return;
        };
        let now = crate::native_activity::observed_now_ms();
        let terminal = matches!(goal.state, GoalState::Completed | GoalState::Cancelled);
        let end = if terminal { goal.updated_at_ms } else { now };
        let wall = end.saturating_sub(goal.created_at_ms).max(0) as u64;
        let handle = self
            .chat_ingress()
            .and_then(|i| i.coordinator.handle(chat).ok().flatten());
        let status = handle.as_ref().map(|h| h.snapshot());
        let running = goal.state == GoalState::Working
            && handle
                .as_ref()
                .is_some_and(|h| matches!(h.control.snapshot().thread_state, ThreadState::Running))
            && status.as_ref().is_some_and(|s| {
                s.task_id == Some(goal.binding.task_id)
                    && matches!(
                        s.phase,
                        NativeWorkerPhase::Working | NativeWorkerPhase::Recovering
                    )
            });
        let state = match goal.state {
            GoalState::Completed => "Completed",
            GoalState::Cancelled => "Cancelled",
            GoalState::Paused => "Paused",
            _ if running => "Working",
            _ if result["phase"] == "failed" || result["phase"] == "stopped" => "Interrupted",
            _ => "Waiting",
        };
        let binding = serde_json::to_string(&(
            &chat.host_id,
            &chat.agent_id,
            &chat.id,
            chat.conversation_id,
            Some(goal.binding.task_id),
        ))
        .unwrap_or_default();
        let live = if running {
            handle.as_ref().and_then(|h| h.live_work_time())
        } else {
            None
        };
        let recorded = core
            .parent()
            .ok_or("Chat timing root unavailable")
            .and_then(|root| {
                let original = crate::native_chat_worker::validated_clock_alias(root, &binding)
                    .map_err(|_| "Retained goal timing could not be verified")?;
                crate::native_goal_timing::recorded_time_with_live_binding_alias(
                    root,
                    &binding,
                    original.as_deref(),
                    goal.created_at_ms,
                    end,
                    live.as_ref(),
                )
                .map_err(|_| "Retained goal timing could not be verified")
            });
        let mut timing = json!({"goal_id":goal.goal_id,"state":state,"running":running,"started_at_ms":goal.created_at_ms,"finished_at_ms":if terminal{Some(end)}else{None},"wall_ms":wall,"sampled_at_ms":now,"active_ms":null,"active_complete":false,"paused_ms":null});
        match recorded {
            Ok(Some(recorded)) => {
                let active = recorded.active_ms;
                timing["active_ms"] = json!(active);
                timing["active_complete"] = json!(recorded.complete);
                timing["recorded_from_ms"] = json!(recorded.recorded_from_ms);
                if recorded.complete {
                    timing["paused_ms"] = json!(wall.saturating_sub(active));
                }
            }
            Ok(None) => timing["measurement_status"] = json!("unavailable_for_retained_history"),
            Err(error) => {
                timing["measurement_status"] = json!("unavailable");
                result["goal_timing_error"] = json!(error);
            }
        }
        result["goal_timing"] = timing;
    }
}
