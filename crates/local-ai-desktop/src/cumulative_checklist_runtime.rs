//! Checklist dispatch on the complete manual-monitoring platform.
use super::*;
use crate::cumulative_checklist::{
    self, ChecklistError, ChecklistOrigin, ChecklistRequest, ChecklistStore,
};

impl CumulativeDirectoryToolControl<'_> {
    /// A low-effort tool choice is retained as an intent, not applied to task
    /// outcomes. The model continues its chosen operation in a Max turn.
    pub(super) fn checklist_reasoning_handoff_pending(
        &self,
    ) -> Result<bool, CumulativePlatformError> {
        let Some(session) = self.current_agent_session()? else {
            return Ok(false);
        };
        let Some(CumulativeAgentSessionStep::ControllerResult {
            tool,
            result_evidence_sha256,
            ..
        }) = session.record.last_step
        else {
            return Ok(false);
        };
        if tool.as_str() != CHECKLIST_TOOL {
            return Ok(false);
        }
        let exchange: Value = read_evidence_json(self.evidence, result_evidence_sha256)?;
        Ok(
            exchange["disposition"]["result"]["status"] == "reasoning_handoff"
                && matches!(
                    exchange["disposition"]["result"]["requested_effort"].as_str(),
                    Some("max" | "high" | "low")
                ),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn propose_model_tool_call_for_step(
        &mut self,
        catalog: &CumulativeToolCatalog,
        surface: &mut CumulativeModelToolSurface,
        call: &ToolCallProposal,
        settings: &CumulativeModelTurnSettings,
        policy: &CumulativeLocalAgentStepPolicy,
        model_turn_id: ModelTurnId,
        occurred_at_ms: i64,
    ) -> Result<(CumulativeToolProposalDisposition, Sha256Digest), CumulativePlatformError> {
        if self.profile.owner_monitored
            && surface.uses_checklist()
            && policy.effective_checklist_effort().is_some()
            && call.name == CHECKLIST_TOOL
            && Some(settings.reasoning_effort) != policy.effective_checklist_effort()
            && settings.tool_call_constraint.is_none()
        {
            self.reobserve_model_tool_surface(
                catalog,
                self.initial_binding.task_id,
                self.initial_binding.node_id,
                surface,
            )?;
            let disposition = CumulativeToolProposalDisposition::ControllerResult {
                result: serde_json::json!({
                    "status":"reasoning_handoff", "operation_applied":false,
                    "requested_effort":policy.effective_checklist_effort(), "proposed_arguments":call.arguments,
                    "instruction":if policy.effective_checklist_effort() == Some(ReasoningEffort::High) { "You selected checklist. Continue this chosen operation in the next Medium-thinking turn; it has not been applied. Use the checklist schema, including operation for an update. Completion remains your declaration, without platform approval or correctness review." } else { "You selected checklist. Continue this chosen operation in the next Max-thinking turn; it has not been applied. Use the checklist schema, including operation for an update. Completion remains your declaration, without platform approval or correctness review." }
                }),
            };
            let retained = put_evidence_json(
                self.evidence,
                &serde_json::json!({
                    "version":1,"surface":surface.receipt(),"model_proposal":call,
                    "model_turn_id":model_turn_id,"tool_call_constraint":null,"disposition":disposition,
                }),
            )?;
            return Ok((disposition, retained.sha256));
        }
        self.propose_model_tool_call_from_turn(
            catalog,
            self.initial_binding.task_id,
            self.initial_binding.node_id,
            surface,
            call,
            settings.tool_call_constraint.as_ref(),
            model_turn_id,
            occurred_at_ms,
        )
    }

    pub(super) fn checklist_store(&self) -> Result<ChecklistStore, CumulativePlatformError> {
        Ok(ChecklistStore::open(
            self.layout.agent_workflows.join("checklists"),
        )?)
    }
    pub(super) fn checklist_summary(
        &self,
        occurred_at_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        let scope =
            self.tactical_plan_scope(self.initial_binding.task_id, self.initial_binding.node_id)?;
        let current = self
            .checklist_store()?
            .ensure(self.evidence, &scope, occurred_at_ms)?;
        Ok(current.record.state.summary())
    }
    pub(super) fn execute_checklist_call(
        &self,
        call: &ToolCallProposal,
        model_turn_id: Option<ModelTurnId>,
        occurred_at_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        let request = match cumulative_checklist::parse(&call.arguments) {
            Ok(request) => request,
            Err(message) => {
                return Ok(
                    serde_json::json!({"status":"failed","recoverable":true,"error_code":"invalid_checklist_request","message":message}),
                );
            }
        };
        let scope =
            self.tactical_plan_scope(self.initial_binding.task_id, self.initial_binding.node_id)?;
        let store = self.checklist_store()?;
        let current = store.ensure(self.evidence, &scope, occurred_at_ms)?;
        let owner_message_at_ms = if current.record.state.remaining == 0 && matches!(request, ChecklistRequest::Add { .. }) {
            checklist_followup_time(self.memory, self.evidence, scope.task_id, scope.node_id, model_turn_id)?
        } else { None };
        let result = match request {
            ChecklistRequest::Read { include_completed,ids,after } => current.record.state.read(include_completed,&ids,after),
            _ => {
                let origin = ChecklistOrigin {call_id:call.call_id,model_turn_id,arguments_sha256:digest_json(&call.arguments)?};
                if owner_message_at_ms.is_some() {
                    store.update_with_owner_followup(self.evidence,&scope,&request,origin,occurred_at_ms,owner_message_at_ms)
                } else {
                    store.update(self.evidence,&scope,&request,origin,occurred_at_ms)
                }
            }.map(|receipt| {
                checklist_mutation_receipt(&receipt.record.state, current.record.state.items.len(),
                    &request, receipt.sha256)
            }),
        };
        match result {
            Ok(result) => Ok(result),
            Err(ChecklistError::InvalidRequest(message)) => Ok(
                serde_json::json!({"status":"failed","recoverable":true,"error_code":"invalid_checklist_request","message":message}),
            ),
            Err(error) => Err(error.into()),
        }
    }

}

fn checklist_mutation_receipt(state: &cumulative_checklist::ChecklistState, previous_len: usize,
    request: &ChecklistRequest, record_sha256: Sha256Digest) -> Value {
    let mut result = serde_json::json!({"status":"settled","counts":state.summary(),
        "revision":state.revision,"record_sha256":record_sha256,"task_completed":state.remaining==0});
    if matches!(request, ChecklistRequest::Add { .. }) {
        result["added_ids"] = serde_json::json!(state.items.iter().skip(previous_len).map(|item|item.id).collect::<Vec<_>>());
    }
    // Terminal handoff still binds the answer to its durable record.
    if state.remaining == 0 { result["final_answer"] = serde_json::json!(state.final_answer); }
    result
}

pub(super) fn checklist_followup_time(memory: &MemoryStore, evidence: &EvidenceStore, task_id: TaskId, node_id: PlanNodeId, turn_id: Option<ModelTurnId>) -> Result<Option<i64>, CumulativePlatformError> {
        let Some(turn_id) = turn_id else { return Ok(None); };
        let Some(turn) = memory.bound_model_turn_by_id(turn_id, evidence)? else { return Ok(None); };
        let Some(conversation) = turn.binding.conversation else { return Ok(None); };
        if turn.binding.task_id != task_id || turn.binding.node_id != node_id {
            return Err(CumulativePlatformError::InvalidForegroundContext);
        }
        let compiled: CompiledRoleSeparatedContext = read_evidence_json(evidence, turn.binding.compiled_context_evidence_sha256)?;
        if compiled.turn_kind != ContextTurnKind::ForegroundOwner { return Ok(None); }
        let source = compiled.packed.iter().find(|item| item.class == ContextItemClass::CurrentOwnerMessage)
            .and_then(|item| item.source_ids.iter().find_map(|id| id.strip_prefix("owner-message:")))
            .and_then(|id| id.split(':').next());
        let Some(source) = source else { return Ok(None); };
        let message_id: MessageId = serde_json::from_value(serde_json::json!(source))?;
        let message = memory.message(message_id)?;
        let native = compiled.current_owner_native_message().ok_or(CumulativePlatformError::InvalidForegroundContext)?;
        if message.role != local_ai_memory::MessageRole::Owner || message.conversation_id != conversation.conversation_id
            || message.branch_id != conversation.branch_id || message.occurred_at_ms > turn.binding.bound_at_ms
            || native.role != ModelRole::User || native.content != vec![local_ai_core::ContentPart::Text(message.content)] {
            return Err(CumulativePlatformError::InvalidForegroundContext);
        }
        Ok(Some(message.occurred_at_ms))
    }

pub(super) fn checklist_step_selected_tools(
    selected: Vec<ToolName>,
    constraint: Option<&ToolCallConstraint>,
    handoff_pending: bool,
) -> Result<Vec<ToolName>, CumulativePlatformError> {
    if handoff_pending && constraint.is_none() {
        // Only this model-selected operation is focused for one turn. Loaded
        // tools, discovery and the complete admitted catalog remain intact.
        return Ok(vec![
            ToolName::parse(CHECKLIST_TOOL).expect("static checklist tool name"),
        ]);
    }
    agent_step_selected_tools(selected, constraint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checklist_mutation_ack_does_not_echo_descriptions_or_drop_terminal_answer() {
        use cumulative_checklist::{ChecklistItem, ChecklistState, ChecklistStatus};
        let state = ChecklistState { revision:3, items:(1..=17).map(|id| ChecklistItem {
            id, description:format!("Distinct required outcome {id}"), status:ChecklistStatus::Pending,
            note:None }).collect(), completed:0, remaining:17, final_answer:None };
        let request = ChecklistRequest::Add { items:(9..=17).map(|id|format!("Distinct required outcome {id}")).collect() };
        let sha = Sha256Digest::hash(b"durable complete checklist");
        let result = checklist_mutation_receipt(&state,8,&request,sha);
        assert_eq!(result["added_ids"],serde_json::json!([9,10,11,12,13,14,15,16,17]));
        assert_eq!(result["counts"],state.summary());
        assert!(!result.to_string().contains("Distinct required outcome"));
        assert!(result.get("added_items").is_none());
        assert!(result.get("final_answer").is_none());
        assert!(result.to_string().len()<350);
        let mut finished=state.clone(); finished.remaining=0;finished.completed=17;
        finished.final_answer=Some("Owner-visible answer".into());
        let update=ChecklistRequest::Update {ids:(1..=17).collect(),status:ChecklistStatus::Completed,note:None,final_answer:finished.final_answer.clone()};
        let terminal=checklist_mutation_receipt(&finished,17,&update,sha);
        assert_eq!(terminal["final_answer"],"Owner-visible answer");
        assert_eq!(terminal["task_completed"],true);
        assert_eq!(state.items[8].description,"Distinct required outcome 9");
    }

    #[test]
    fn explicit_medium_checklist_effort_overrides_max_and_roundtrips() {
        let mut policy = CumulativeLocalAgentStepPolicy {
            expected_completion_text: "DONE".into(),
            remaining_attempts: 1,
            nested_research_queue_wait_ms: 30_000,
            nested_research_maximum_runtime_ms: 60_000,
            required_tool_call: None,
            checklist_max_reasoning: true,
            checklist_reasoning_effort: None,
            completion_trigger: CumulativeAgentCompletionTrigger::ExplicitTextOnly,
            action_meta_protocol: CumulativeActionMetaProtocol::Disabled,
        };
        assert_eq!(
            policy.effective_checklist_effort(),
            Some(ReasoningEffort::Max)
        );
        let legacy = serde_json::to_value(&policy).unwrap();
        assert!(legacy.get("checklist_reasoning_effort").is_none());
        policy.checklist_reasoning_effort = Some(ReasoningEffort::High);
        let restored: CumulativeLocalAgentStepPolicy =
            serde_json::from_value(serde_json::to_value(&policy).unwrap()).unwrap();
        assert_eq!(
            restored.effective_checklist_effort(),
            Some(ReasoningEffort::High)
        );
        policy.checklist_max_reasoning = false;
        assert_eq!(
            policy.effective_checklist_effort(),
            Some(ReasoningEffort::High)
        );
    }
    #[test]
    fn model_selected_checklist_handoff_focuses_max_without_losing_loaded_tools() {
        let loaded = ["file.read", "file.write", "process.run", CHECKLIST_TOOL]
            .into_iter()
            .map(|name| ToolName::parse(name).unwrap())
            .collect::<Vec<_>>();
        let original = loaded.clone();
        let selected = checklist_step_selected_tools(loaded.clone(), None, true).unwrap();
        assert_eq!(selected, vec![ToolName::parse(CHECKLIST_TOOL).unwrap()]);
        assert_eq!(loaded, original);
        assert_eq!(
            checklist_step_selected_tools(loaded.clone(), None, false).unwrap(),
            loaded
        );
        assert_eq!(
            model_turn_reasoning_effort_for_profile(
                CumulativeAgentReasoningProfile::MaxPlanningHighImplementation,
                ReasoningEffort::Max,
                true,
                false,
                &selected,
            ),
            ReasoningEffort::Max
        );
        assert_eq!(
            model_turn_reasoning_effort_for_profile(
                CumulativeAgentReasoningProfile::MaxPlanningHighImplementation,
                ReasoningEffort::Max,
                true,
                false,
                &[ToolName::parse("process.run").unwrap()],
            ),
            ReasoningEffort::Low
        );
        assert_eq!(
            model_turn_reasoning_effort_for_profile(
                CumulativeAgentReasoningProfile::MaxPlanningHighImplementation,
                ReasoningEffort::Max,
                true,
                false,
                &[ToolName::parse("file.write").unwrap()],
            ),
            ReasoningEffort::High
        );
    }
}
