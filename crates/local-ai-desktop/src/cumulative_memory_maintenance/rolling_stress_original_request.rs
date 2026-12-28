fn original_summary_request(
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
            "Required final summary of this working turn. Use the complete context above, including relevant previous rolling memory, the completed work and its actual settled outcome. Rewrite only Topic and Body for the next working turn. Preserve owner changes, chosen approach, actual outcomes, unfinished work, open choices and next action. In Body include Key details: exact requirements, important constraints, chosen approach and actual results still needed to continue; and What's left / still deciding: work left unfinished, checks still needed and choices still open, each with the next action or decision needed. Record a result only when actually observed and a decision only when actually made; update this passage as work is completed or choices are settled. For complex work aim for about 1500-2000 tokens of saved Topic and Body, excluding thinking; use fewer when sufficient, never pad or repeat information merely to reach the target. Do not copy raw private reasoning or stack summaries. Keep useful same-project knowledge if the goal changed, and a return point for temporary detours. Platform supplies live problem/plan/checklist counts separately. A rejected call was not executed. {}", if response.message.tool_calls.is_empty() {format!("Settled outcome: {outcome}")} else {"The preceding tool result is the actual settled outcome.".into()}))],
        reasoning_content: None, tool_calls: Vec::new(),
    });
    request.historical_tool_names = local_ai_core::retained_model_tool_names(
        &parent.historical_tool_names,
        &parent.tools,
        &request.messages,
    );
    // Retain a constrained generation schema in the prefix, while the native
    // summary route forces tool_choice=none.
    // Freeze the complete original R34 contract, including its accepted
    // optional next-input file selections. Do not inherit new active notes.
    request.output_constraint = Some(local_ai_core::ModelOutputConstraint {
        json_schema: json!({"type":"object","additionalProperties":false,"required":["topic","body"],
            "properties":{"topic":{"type":"string","minLength":1},"body":{"type":"string","minLength":1},
                "next_turn_files":crate::cumulative_file_feed::request_schema()}}),
    });
    request.max_output_tokens = parent.summary_reserve_tokens;
    request.summary_reserve_tokens = 0;
    request.reasoning_effort = reasoning_effort;
    request.max_reasoning_tokens = match reasoning_effort {
        ReasoningEffort::Low => None,
        ReasoningEffort::High => Some(1024.min(request.max_output_tokens)),
        ReasoningEffort::Max => Some(4096.min(request.max_output_tokens)),
    };
    Ok(request)
}
