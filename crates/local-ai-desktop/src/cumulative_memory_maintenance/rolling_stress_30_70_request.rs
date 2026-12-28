fn frozen_30_70_summary_request(
    parent: &ModelRequest,
    response: &local_ai_core::ModelResponse,
    outcome: &serde_json::Value,
    reasoning_effort: ReasoningEffort,
) -> Result<ModelRequest, String> {
    if parent.summary_reserve_tokens == 0 || response.request_id != parent.request_id {
        return Err("No reserved summary capacity or mismatched working response".into());
    }
    let mut request = parent.clone();
    request.request_id = MessageId::new();
    request.messages.push(response.message.clone());
    for call in &response.message.tool_calls {
        request.messages.push(ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: call.call_id,
                result: outcome.clone(),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        });
    }
    request.messages.push(ModelMessage { role: ModelRole::User,
        content: vec![ContentPart::Text(format!(
            "Required final summary of this working turn. Use the complete context above, including relevant previous rolling memory, the completed work and its actual settled outcome. Rewrite only Topic and Body for the next working turn. Preserve owner changes, chosen approach, actual outcomes, unfinished work, open choices and next action. In Body include Key details: exact requirements, important constraints, chosen approach and actual results still needed to continue; and What's left / still deciding: work left unfinished, checks still needed and choices still open, each with the next action or decision needed. Record a result only when actually observed and a decision only when actually made; update this passage as work is completed or choices are settled. For complex work use about {} tokens of saved Topic and Body as a soft target, excluding thinking; the summary ceiling is {} tokens, subject to the next-input budget and small platform footer. Use fewer when sufficient; never pad or repeat information merely to reach the target. Only {} tokens of this reserve may be used for thinking. Do not copy raw private reasoning or stack summaries. Keep useful same-project knowledge if the goal changed, and a return point for temporary detours. Platform supplies live problem/plan/checklist counts separately. A rejected call was not executed. {}", parent.summary_reserve_tokens.saturating_mul(60) / 100, parent.summary_reserve_tokens.saturating_mul(70) / 100, parent.summary_reserve_tokens.saturating_mul(30) / 100, if response.message.tool_calls.is_empty() {format!("Settled outcome: {outcome}")} else {"The preceding tool result is the actual settled outcome.".into()}))],
        reasoning_content: None, tool_calls: Vec::new(),
    });
    request.historical_tool_names = local_ai_core::retained_model_tool_names(
        &parent.historical_tool_names,
        &parent.tools,
        &request.messages,
    );
    // Retain a constrained generation schema in the prefix, while the native
    // summary route forces tool_choice=none.
    request.output_constraint = Some(crate::cumulative_rolling_context::output_constraint());
    request.max_output_tokens = parent.summary_reserve_tokens;
    request.summary_reserve_tokens = 0;
    request.reasoning_effort = reasoning_effort;
    // Owner-selected 30/70 split applies to this summary reserve only;
    // ordinary Main planning and implementation settings stay unchanged.
    request.max_reasoning_tokens = Some(request.max_output_tokens.saturating_mul(30) / 100);
    Ok(request)
}
