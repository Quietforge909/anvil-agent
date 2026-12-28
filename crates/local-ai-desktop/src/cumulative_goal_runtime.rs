//! Goal controls on the complete owner-monitored runtime.
use super::*;
use crate::cumulative_goal_control::{
    GoalBinding, GoalCallIdentity, GoalCheckpoint, GoalControlStore, GoalOperation, GoalRecord,
    GoalRunDirective, GoalState, is_goal_control,
};

pub(super) const GOAL_CONTEXT_ITEM_ID: &str = "current-durable-goal";

impl CumulativeDirectoryToolControl<'_> {
    fn goal_binding(&self) -> Result<GoalBinding, CumulativePlatformError> {
        let active = self.memory.active_goal_plan(self.initial_binding.task_id)?;
        self.tactical_plan_scope(self.initial_binding.task_id, self.initial_binding.node_id)?;
        Ok(GoalBinding {
            owner_id: self.owner_id,
            owner_goal_id: active.goal.goal_id,
            task_id: active.goal.task_id,
            conversation_id: active.goal.conversation_id,
            workbench_id: self.initial_binding.workbench_id,
        })
    }

    fn goal_store(&self) -> Result<GoalControlStore, CumulativePlatformError> {
        Ok(GoalControlStore::open(
            &self.layout.agent_workflows.join("goal-control.db"),
        )?)
    }

    pub fn current_durable_goal(&self) -> Result<Option<GoalRecord>, CumulativePlatformError> {
        if !self.layout.agent_workflows.join("goal-control.db").exists() {
            return Ok(None);
        }
        self.goal_store()?
            .load(&self.goal_binding()?)
            .map_err(Into::into)
    }

    /// Connect a newly started owner task to the existing goal controls. The
    /// binding references the complete retained owner request; this lifecycle
    /// record does not replace that request or invent a second task/plan.
    /// Existing waiting, paused and terminal records are never restarted.
    pub fn initialize_owner_task_goal(
        &self,
        now_ms: i64,
    ) -> Result<GoalRecord, CumulativePlatformError> {
        if !self.profile.owner_monitored {
            return Err(CumulativePlatformError::InvalidModelTurn);
        }
        if let Some(goal) = self.current_durable_goal()? {
            return Ok(goal);
        }
        let call = ToolCallProposal {
            call_id: local_ai_core::MessageId::new(),
            name: "goal.create".into(),
            arguments: serde_json::json!({
                "objective": "Complete the current owner task according to its full retained request.",
                "completion_criteria": ["The owner's stated work and checks are complete."]
            }),
        };
        let result = self.apply_owner_goal_control(&call, now_ms)?;
        if result["status"] != "settled" {
            return Err(CumulativePlatformError::InvalidCumulativeToolAction);
        }
        self.current_durable_goal()?
            .ok_or(CumulativePlatformError::InvalidCumulativeToolAction)
    }

    pub fn owner_conversation_preempts_goal(
        &self,
        received_at_ms: i64,
    ) -> Result<bool, CumulativePlatformError> {
        if !self.layout.agent_workflows.join("goal-control.db").exists() {
            return Ok(true);
        }
        Ok(self
            .goal_store()?
            .accepts_owner_continuation(&self.goal_binding()?, received_at_ms)?)
    }

    /// Host/runner entry point before queuing inference. A foreground owner
    /// message never consumes a due wake. Pending model turns settle first:
    /// their stored intent already owns the exact tool/result replay.
    pub fn poll_durable_goal(
        &self,
        now_ms: i64,
        foreground_pending: bool,
    ) -> Result<GoalRunDirective, CumulativePlatformError> {
        if !self.layout.agent_workflows.join("goal-control.db").exists() {
            return Ok(if foreground_pending {
                GoalRunDirective::Foreground { goal: None }
            } else {
                GoalRunDirective::Run {
                    goal: None,
                    woke: false,
                }
            });
        }
        if self
            .current_agent_session()?
            .is_some_and(|s| s.record.pending_turn.is_some())
        {
            return Ok(GoalRunDirective::Run {
                goal: self.current_durable_goal()?,
                woke: false,
            });
        }
        Ok(self
            .goal_store()?
            .poll(&self.goal_binding()?, now_ms, foreground_pending)?)
    }

    /// Owner-facing callers use the same scoped contract and durable receipts
    /// as model calls; model authority cannot change an owner request or budget.
    pub fn apply_owner_goal_control(
        &self,
        call: &ToolCallProposal,
        now_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        self.execute_goal_call(call, None, now_ms)
    }

    pub(super) fn execute_goal_call(
        &self,
        call: &ToolCallProposal,
        turn_id: Option<ModelTurnId>,
        now_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        if !self.profile.owner_monitored || !is_goal_control(&call.name) {
            return Ok(
                serde_json::json!({"status":"failed","recoverable":true,"error_code":"goal_unavailable"}),
            );
        }
        let desktop_mode = crate::cumulative_goal_control::desktop_goal_authorization();
        if desktop_mode == Some(false)
            || (desktop_mode.is_some() && turn_id.is_some() && call.name == "goal.create")
        {
            return Ok(serde_json::json!({
                "status":"failed", "recoverable":true,
                "error_code":"owner_goal_authorization_required",
                "detail":"The owner must explicitly create a durable goal for this desktop chat.",
            }));
        }
        let operation = match GoalOperation::parse(&call.name, call.arguments.clone()) {
            Ok(operation) => operation,
            Err(error) => {
                return Ok(serde_json::json!({"status":"failed","recoverable":true,
                "error_code":"goal_arguments","detail":error.to_string()}));
            }
        };
        let session = self.current_agent_session()?;
        let checkpoint = GoalCheckpoint {
            plan_id: self.initial_binding.plan_id,
            plan_revision: self.initial_binding.plan_revision,
            node_id: self.initial_binding.node_id,
            session_revision: session.as_ref().map(|s| s.record.revision),
            session_evidence_sha256: session.as_ref().map(|s| s.evidence_sha256),
        };
        let identity = GoalCallIdentity {
            model_turn_id: turn_id,
            requested_at_ms: turn_id
                .map(|id| self.memory.bound_model_turn_by_id(id, self.evidence))
                .transpose()?
                .flatten()
                .map(|turn| turn.request.queued_at_ms),
            call_id: call.call_id,
            tool: call.name.clone(),
            arguments_sha256: canonical_json_sha256(&call.arguments)?,
        };
        Ok(self.goal_store()?.apply(
            &self.goal_binding()?,
            &checkpoint,
            &identity,
            operation,
            now_ms,
        )?)
    }

    pub(super) fn durable_goal_context(
        &self,
    ) -> Result<Option<ContextItem>, CumulativePlatformError> {
        let Some(goal) = self.current_durable_goal()? else {
            return Ok(None);
        };
        goal_context_item(&goal).map(Some)
    }

    pub(super) fn durable_goal_needs_continuation(&self) -> Result<bool, CumulativePlatformError> {
        Ok(self
            .current_durable_goal()?
            .is_some_and(|g| !matches!(g.state, GoalState::Completed | GoalState::Cancelled)))
    }
}

pub(super) fn goal_context_item(goal: &GoalRecord) -> Result<ContextItem, CumulativePlatformError> {
    let (status, next_action) = match goal.state {
        GoalState::Working => ("active", "Already active. Continue this goal; use goal.update to change its objective or criteria. Do not call goal.create."),
        GoalState::Waiting => ("waiting", "Already created and waiting. Use goal.resume to continue the same goal; do not call goal.create."),
        GoalState::Paused => ("paused", "Already created and paused. Use goal.resume to continue the same goal; do not call goal.create."),
        GoalState::Completed => ("completed", "Already completed. Retain this result; reopening requires a new owner continuation."),
        GoalState::Cancelled => ("cancelled", "Already cancelled. Retain this cancellation; do not recreate or resume this goal."),
    };
    let content = serde_json::json!({
        "kind":"current_durable_goal", "status":status, "already_created":true,
        "next_action":next_action, "goal":{
            "objective":goal.objective,"completion_criteria":goal.completion_criteria,
            "state":goal.state,"wake_at_ms":goal.wake_at_ms,"job_id":goal.job_id,
            "reason":goal.reason,"result":goal.result
        },
        "continuation":"The current owner message takes priority. Reuse this goal and existing plan across turns, compaction and restarts. A reply or completed step does not finish the goal; goal.finish declares completion. Existing tools, model settings and allowance remain in effect."
    });
    Ok(ContextItem::new(
        GOAL_CONTEXT_ITEM_ID,
        ContextItemClass::ActiveExecutionState,
        serde_json::to_string(&content)?,
        vec![format!("durable-goal:{}:{}", goal.goal_id, goal.revision)],
    )
    .with_semantic_key("goal.lifecycle")
    .with_priority(950))
}
