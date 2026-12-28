//! Explicit evidence for a call whose qualified definition was loaded after generation.
use super::*;
use serde_json::{Value, json};
use local_ai_core::ToolDefinition;


#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomaticToolLoadBinding {
    pub version: u8,
    pub kind: String,
    pub model_turn_id: ModelTurnId,
    pub raw_call: ToolCallProposal,
    pub proposal_evidence_sha256: Sha256Digest,
    pub catalog_revision: u64,
    pub catalog_integrity_sha256: Sha256Digest,
    pub input_schema_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_call: Option<ToolCallProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoding: Option<AutomaticToolCallDecoding>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomaticToolCallDecoding {
    pub source_tool: ToolDefinition,
    /// Exact bytes hashed by the owning turn, including the original settings
    /// and catalog receipt identity. Never substitute current mutable state.
    pub turn_intent_json: String,
}

impl AutomaticToolLoadBinding {
    #[must_use]
    pub const fn bound_call(&self) -> &ToolCallProposal {
        match &self.bound_call { Some(call) => call, None => &self.raw_call }
    }

    fn valid_decoding(&self) -> bool {
        match (self.version, &self.bound_call, &self.decoding) {
            (1, None, None) => true,
            (2, Some(bound), Some(decoding)) => {
                if bound.call_id != self.raw_call.call_id || bound.name != self.raw_call.name
                    || decoding.source_tool.name != self.raw_call.name
                    || canonical_json_sha256(&decoding.source_tool.input_schema).ok() != Some(self.input_schema_sha256) {
                    return false;
                }
                let Ok(intent) = serde_json::from_str::<Value>(&decoding.turn_intent_json) else { return false; };
                if intent["domain"] != "local-ai-cumulative-model-turn-intent-v1" { return false; }
                let Ok(context) = serde_json::from_value::<local_ai_core::tool_interface::NativeToolDecodeContext>(intent["settings"].clone()) else { return false; };
                context.project(&decoding.source_tool).and_then(|tool| local_ai_core::tool_interface::decode_call(&tool, &self.raw_call))
                    .is_ok_and(|call| call == *bound)
            }
            _ => false,
        }
    }

    #[must_use]
    pub fn matches_proposal(&self, proposal: &Value) -> bool {
        let surface = &proposal["surface"];
        let policy = &surface["automatic_loading"];
        let action = &proposal["disposition"]["proposal"];
        self.valid_decoding() && self.kind == "automatic_tool_load_binding"
            && proposal["version"] == 1
            && proposal["model_turn_id"] == json!(self.model_turn_id)
            && proposal["model_proposal"] == json!(self.raw_call)
            && proposal["disposition"]["kind"] == "action_proposal"
            && action["call_id"] == json!(self.raw_call.call_id)
            && action["name"] == self.raw_call.name
            && action["arguments"] == self.raw_call.arguments
            && action["catalog_revision"] == self.catalog_revision
            && surface["catalog_revision"] == self.catalog_revision
            && surface["catalog_integrity_sha256"] == json!(self.catalog_integrity_sha256)
            && policy["owner_monitored"] == true && policy["enabled"] == true
            && policy["last_transition"]["call_id"] == json!(self.raw_call.call_id)
            && policy["last_transition"]["tool"] == self.raw_call.name
            && policy["capacity"].as_u64().is_some_and(|n| (1..=3).contains(&n))
            && surface["selected_tools"].as_array()
                .is_some_and(|names| names.iter().any(|name| name == &self.raw_call.name))
    }

    pub(super) fn matches_attempt(
        &self,
        attempt: &ActionAttempt,
        request: &ModelRequest,
        turn: &super::super::ModelTurnBinding,
        evidence: &EvidenceStore,
    ) -> Result<bool, MemoryStoreError> {
        let proposal: Value = read_bound_json(evidence, self.proposal_evidence_sha256)?;
        let scope = &proposal["surface"]["scope"];
        Ok(self.matches_proposal(&proposal)
            && self.model_turn_id == turn.turn_id
            && self.catalog_revision == turn.catalog_revision
            && self.catalog_revision == attempt.catalog_revision
            && self.catalog_integrity_sha256 == turn.catalog_integrity_sha256
            && self.input_schema_sha256 == attempt.input_schema_sha256
            && self.decoding.as_ref().is_none_or(|decoding| {
                Sha256Digest::hash(decoding.turn_intent_json.as_bytes()) == turn.intent_sha256
            })
            && !request.tools.iter().any(|tool| tool.name == self.raw_call.name)
            && scope["task_id"] == json!(attempt.task_id)
            && scope["plan_id"] == json!(attempt.plan_id)
            && scope["plan_revision"] == attempt.plan_revision
            && scope["plan_integrity_sha256"] == json!(attempt.plan_integrity_sha256)
            && scope["node_id"] == json!(attempt.node_id))
    }
}
