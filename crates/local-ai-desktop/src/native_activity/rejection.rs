//! A rejected proposal is a settled Core decision, never an executed action.
use super::*;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RejectionProof {
    session_sha256: Sha256Digest,
    response_sha256: Sha256Digest,
    request_id: MessageId,
}

impl NativeActivityStore {
    /// The caller has already settled the original ContinueRequired decision.
    /// Failure here is diagnostic only and cannot change that decision.
    pub fn notify_rejected_call(
        &self,
        memory: &MemoryStore,
        call: &ToolCallProposal,
        turn: ModelTurnId,
        session_sha256: Sha256Digest,
        at: i64,
    ) {
        if let Err(error) = self.rejected_call(memory, call, turn, session_sha256, at) {
            self.note_error(error);
        }
    }

    fn rejected_call(
        &self,
        memory: &MemoryStore,
        call: &ToolCallProposal,
        turn: ModelTurnId,
        session_sha256: Sha256Digest,
        at: i64,
    ) -> Result<u64> {
        let bound = memory
            .bound_model_turn_by_id(turn, &self.evidence)?
            .ok_or("Rejected call has no retained model turn")?;
        let conversation = bound
            .binding
            .conversation
            .ok_or("Rejected call has no conversation binding")?;
        if bound.binding.task_id != self.scope.task_id
            || conversation.conversation_id != self.scope.conversation_id
            || bound.binding.session_id != self.scope.session_id
            || bound.head.status != local_ai_memory::ModelTurnStatus::Completed
        {
            return Err("Rejected call belongs to another scope or incomplete model turn".into());
        }
        let dispatch = memory
            .bound_model_dispatch(turn, &self.evidence)?
            .ok_or("Rejected call has no retained dispatch")?;
        let terminal = memory
            .model_turn_terminal_result(dispatch.execution_id, &self.evidence)?
            .ok_or("Rejected call has no terminal result")?;
        if terminal.outcome != local_ai_memory::ModelTurnOutcome::Completed
            || terminal.turn_id != turn
            || terminal.request_id != bound.binding.request_id
        {
            return Err("Rejected call has no completed original response".into());
        }
        let proof = RejectionProof {
            session_sha256,
            response_sha256: terminal
                .response_evidence_sha256
                .ok_or("Rejected call has no response evidence")?,
            request_id: terminal.request_id,
        };
        let session = self.read_json(session_sha256)?;
        if session["settled_turn_idempotency_key"] != json!(bound.binding.idempotency_key)
            || bound.head.result_sha256 != Some(proof.response_sha256)
        {
            return Err("Rejected call settlement does not match its original response".into());
        }
        self.record_rejection(call, turn, proof, at)
    }

    fn record_rejection(
        &self,
        call: &ToolCallProposal,
        turn: ModelTurnId,
        proof: RejectionProof,
        at: i64,
    ) -> Result<u64> {
        let (original, _) = self.verify_rejection(call.call_id, &call.name, turn, &proof)?;
        if original != *call {
            return Err("Rejected call arguments differ from original response".into());
        }
        self.upsert(
            &format!("call:{}", call.call_id),
            &call.name,
            "tool",
            Some(call.call_id),
            Some(turn),
            at,
            |record| {
                if record.sources.exchange.is_some()
                    || record.sources.observation.is_some()
                    || record.sources.compaction.is_some()
                {
                    return Err(
                        "An executed or controller-result activity cannot become a rejection"
                            .into(),
                    );
                }
                if record
                    .sources
                    .rejection
                    .as_ref()
                    .is_some_and(|old| old != &proof)
                {
                    return Err("Changed rejection proof for the same call".into());
                }
                bind_model_tool(record, &call.name)?;
                record.scope_ended = true;
                record.sources.rejection = Some(proof);
                Ok(())
            },
        )
    }

    fn verify_rejection(
        &self,
        call_id: MessageId,
        name: &str,
        turn: ModelTurnId,
        proof: &RejectionProof,
    ) -> Result<(ToolCallProposal, String)> {
        let session = self.read_json(proof.session_sha256)?;
        if session["version"] != 1
            || !session["pending_turn"].is_null()
            || session["scope"]["task_id"] != json!(self.scope.task_id)
            || session["scope"]["workbench_id"] != json!(self.scope.workbench_id)
            || session["last_step"]["kind"] != "continue_required"
            || session["last_step"]["model_turn_id"] != json!(turn)
        {
            return Err("Rejection is not this scope's settled ContinueRequired decision".into());
        }
        let response: local_ai_core::ModelResponse =
            serde_json::from_value(self.read_json(proof.response_sha256)?)?;
        if response.request_id != proof.request_id
            || response.message.role != local_ai_core::ModelRole::Assistant
            || response.message.tool_calls.len() != 1
        {
            return Err("Rejection has no unique original assistant call".into());
        }
        let call = response.message.tool_calls.into_iter().next().unwrap();
        if call.call_id != call_id || call.name != name {
            return Err("Rejection model-call identity changed".into());
        }
        let feedback = session["last_step"]["feedback"]
            .as_str()
            .filter(|text| !text.is_empty())
            .ok_or("Rejection reason missing")?;
        Ok((call, feedback.into()))
    }

    pub(super) fn rejection_source(
        &self,
        record: &Record,
        proof: &RejectionProof,
    ) -> Result<(String, Value, Value, Option<Sha256Digest>)> {
        let (call, reason) = self.verify_rejection(
            record.call_id.ok_or("Rejection call missing")?,
            record
                .model_tool
                .as_deref()
                .ok_or("Rejection tool missing")?,
            record.model_turn_id.ok_or("Rejection turn missing")?,
            proof,
        )?;
        Ok((
            "failed".into(),
            call.arguments,
            json!({"status":"failed","error_code":"tool_call_rejected",
                "execution_state":"not_executed","message":reason,
                "original_response_sha256":proof.response_sha256,
                "settled_session_sha256":proof.session_sha256}),
            Some(proof.session_sha256),
        ))
    }
}

#[cfg(test)]
#[path = "rejection/tests.rs"]
mod tests;
