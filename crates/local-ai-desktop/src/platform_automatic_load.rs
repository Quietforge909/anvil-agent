//! Decode late-loaded calls with the frozen native interface and retain both forms.
use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn bind(
    owner_monitored: bool,
    evidence: &EvidenceStore,
    catalog: &CumulativeToolCatalog,
    queued: &CumulativeQueuedModelTurnReceipt,
    call: &ToolCallProposal,
    original: CumulativeModelToolCallBinding,
    proposal_sha256: Sha256Digest,
    discovered: &CumulativeDiscoveredToolProposal,
) -> Result<(CumulativeDiscoveredToolProposal, CumulativeModelToolCallBinding), CumulativePlatformError> {
    if !owner_monitored || queued.model_request.tools.iter().any(|tool| tool.name == call.name) {
        return Ok((discovered.clone(), original));
    }
    let proposal: Value = read_evidence_json(evidence, proposal_sha256)?;
    if proposal["surface"]["automatic_loading"]["enabled"] != true {
        return Ok((discovered.clone(), original));
    }
    if !matches!(original, CumulativeModelToolCallBinding::Completed) {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let name = ToolName::parse(&call.name)
        .map_err(|_| CumulativePlatformError::InvalidModelTurn)?;
    let revision = catalog.receipt().catalog_revision;
    let tool = catalog.catalog().catalog_tool(revision, &name)?;
    let source_tool = selected_model_tool(catalog, &name)?;
    let intent_sha256 = queued.turn.binding.intent_sha256;
    let receipt = evidence.verify(intent_sha256)?;
    let bytes = evidence.read_verified(intent_sha256, receipt.bytes, MAX_MODEL_INPUT_OBJECT_BYTES)?;
    let turn_intent_json = String::from_utf8(bytes).map_err(|_| CumulativePlatformError::InvalidModelTurn)?;
    let intent: Value = serde_json::from_str(&turn_intent_json)?;
    let context: local_ai_core::tool_interface::NativeToolDecodeContext = serde_json::from_value(intent["settings"].clone())?;
    let definition = context.project(&source_tool).map_err(CumulativePlatformError::InvalidModelToolArguments)?;
    let bound = local_ai_core::tool_interface::decode_call(&definition, call)
        .map_err(CumulativePlatformError::InvalidModelToolArguments)?;
    let binding = local_ai_memory::AutomaticToolLoadBinding {
        version: 2, kind: "automatic_tool_load_binding".into(),
        model_turn_id: queued.turn.binding.turn_id, raw_call: call.clone(),
        proposal_evidence_sha256: proposal_sha256,
        catalog_revision: revision,
        catalog_integrity_sha256: serde_json::from_value(proposal["surface"]["catalog_integrity_sha256"].clone())?,
        input_schema_sha256: tool.input_schema_sha256,
        bound_call: Some(bound.clone()),
        decoding: Some(local_ai_memory::AutomaticToolCallDecoding { source_tool, turn_intent_json }),
    };
    if !binding.matches_proposal(&proposal) {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let retained = put_evidence_json(evidence, &binding)?;
    let mut decoded = discovered.clone();
    decoded.arguments = bound.arguments;
    Ok((decoded, CumulativeModelToolCallBinding::ControllerBound {
        binding_evidence_sha256: retained.sha256,
    }))
}
