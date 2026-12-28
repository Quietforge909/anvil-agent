//! Explicit cold-resume summary mode. The caller reconstructs a verified,
//! settled working turn; this adapter renders its complete source context.
//! Ordinary held-context summaries keep their strict native-parent binding.

use super::{
    ContentPart, FinishReason, HeldWorkingContext, LlamaCppAdapterError, LlamaCppServerAdapter,
    LlamaCppWireProtocol, ModelRequest, ModelRequestPreflight, ModelResponse, ModelRole,
    RenderedRequest, input_count_retry, render_request_mode,
};

impl LlamaCppServerAdapter {
    fn render_replayed_context_summary(
        &self,
        request: &ModelRequest,
        parent: &ModelRequest,
        response: &ModelResponse,
    ) -> Result<RenderedRequest, LlamaCppAdapterError> {
        let prefix = parent.messages.len();
        if self.held_working_context.is_some()
            || parent.summary_reserve_tokens == 0
            || response.request_id != parent.request_id
            || response.model != self.profile.identity
            || request.session_id != parent.session_id
            || request.context_budget_tokens != parent.context_budget_tokens
            || request.summary_reserve_tokens != 0
            || u64::from(request.max_output_tokens) > u64::from(parent.max_output_tokens).saturating_sub(response.usage.output_tokens)
            || request.tools != parent.tools
            || request.messages.len() != prefix + response.message.tool_calls.len() + 2
            || request.messages[..prefix] != parent.messages
            || request.messages[prefix] != response.message
            || request
                .messages
                .last()
                .is_none_or(|m| m.role != ModelRole::User)
        {
            return Err(LlamaCppAdapterError::ContextContinuation(
                "cold summary must replay the exact settled parent, response and tool definitions into an empty adapter".into(),
            ));
        }
        for (message, call) in request.messages[prefix + 1..request.messages.len() - 1]
            .iter()
            .zip(&response.message.tool_calls)
        {
            if message.role != ModelRole::Tool
                || !matches!(message.content.as_slice(),
                    [ContentPart::ToolResult { call_id, .. }] if *call_id == call.call_id)
            {
                return Err(LlamaCppAdapterError::ContextContinuation(
                    "cold summary tool outcome does not match the settled call".into(),
                ));
            }
        }
        // Preserve the full logical context and tools. Summary mode forces
        // tool_choice=none and disables parsing/execution of new tool calls.
        let mut rendered = render_request_mode(&self.profile, request, self.image_evidence.as_ref(), true)?;
        if self.profile.wire_protocol.replays_parent() {
            super::vllm::retain_incomplete(&mut rendered, &response.incomplete_tool_calls)?;
            rendered.body["tool_choice"] = serde_json::json!("none");
            // Cold recovery must use the same native projection as working
            // turns and warm summaries, including compact guidance and layout.
            if self.stable_platform_prefix {
                super::platform_prefix::arrange_with_projection(
                    &mut rendered.body,
                    self.projection_runtime.as_ref(),
                    self.turn_metadata.as_ref(),
                )?;
            }
        }
        Ok(rendered)
    }

    /// Count a complete verified working-context replay after a runtime restart.
    /// This is explicit recovery, never a fallback for a mismatched live parent.
    pub fn preflight_replayed_context_summary(
        &self,
        request: &ModelRequest,
        parent: &ModelRequest,
        response: &ModelResponse,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelRequestPreflight, LlamaCppAdapterError> {
        let rendered = self.render_replayed_context_summary(request, parent, response)?;
        if self.profile.wire_protocol == LlamaCppWireProtocol::VllmOpenAiV1 {
            return Ok(ModelRequestPreflight {
                input_tokens: u64::from(self.vllm_count_rendered(&rendered, cancelled)?),
                counter_identity: "vllm:/tokenize:replayed-working-context-summary-v1".into(),
            });
        }
        let counted = if matches!(self.profile.wire_protocol,
            LlamaCppWireProtocol::LlamaCpp | LlamaCppWireProtocol::LlamaCppOpenAiV1) {
            input_count_retry::post_journaled(
                &self.count_client,
                &rendered.body,
                &request.request_id.to_string(),
                cancelled,
                self.stream_journal.as_ref().map(|j|j.path.as_path()),
            )?
        } else {
            self.control_client.post_json(
                "/v1/chat/completions/input_tokens",
                &rendered.body,
                cancelled,
            )?
        };
        if counted.status_code != 200 {
            return Err(LlamaCppAdapterError::TokenCountHttpStatus(
                counted.status_code,
            ));
        }
        let input_tokens = counted
            .body
            .get("input_tokens")
            .and_then(serde_json::Value::as_u64)
            .filter(|tokens| *tokens > 0 && u32::try_from(*tokens).is_ok())
            .ok_or(LlamaCppAdapterError::InvalidTokenCountResponse)?;
        Ok(ModelRequestPreflight {
            input_tokens,
            counter_identity: "llama.cpp:replayed-working-context-summary-v1:input_tokens".into(),
        })
    }

    /// Summarize the exact recovered context without repeating working inference
    /// or any tool action. A later shortening retry can use this new held result.
    pub fn infer_replayed_context_summary(
        &mut self,
        request: &ModelRequest,
        parent: &ModelRequest,
        response: &ModelResponse,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, LlamaCppAdapterError> {
        let rendered = self.render_replayed_context_summary(request, parent, response)?;
        let inference = self.infer_rendered(request, rendered, cancelled, true);
        let result = match &inference {
            Ok(response) => response,
            Err(LlamaCppAdapterError::RejectedSummaryOutput { response, .. }) => response.as_ref(),
            Err(_) => return inference,
        };
        if matches!(
            result.finish_reason,
            FinishReason::Stop | FinishReason::OutputLimit
        ) && result.incomplete_tool_calls.is_empty()
        {
            self.held_working_context = Some(HeldWorkingContext {
                request: request.clone(),
                response: result.message.clone(),
                incomplete_tool_calls: result.incomplete_tool_calls.clone(),
                completion_id: self
                    .last_telemetry
                    .as_ref()
                    .expect("completed telemetry")
                    .completion_id
                    .clone(),
            });
        }
        inference
    }
}
