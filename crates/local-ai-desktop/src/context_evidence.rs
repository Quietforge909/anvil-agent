//! Existing bounded evidence readers shared by desktop context and compatibility runners.
use crate::context_error::ContextError as CumulativePlatformError;
use local_ai_core::{FinishReason, ModelResponse, Sha256Digest};
use local_ai_store::EvidenceStore;
use serde::de::DeserializeOwned;
const MAX_MODEL_INPUT_OBJECT_BYTES: u64 = 16 * 1024 * 1024;
fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}
pub fn read_evidence_json<T: DeserializeOwned>(
    evidence: &EvidenceStore,
    digest: Sha256Digest,
) -> Result<T, CumulativePlatformError> {
    let receipt = evidence.verify(digest)?;
    let bytes = evidence.read_verified(digest, receipt.bytes, MAX_MODEL_INPUT_OBJECT_BYTES)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn read_retained_model_response(
    evidence: &EvidenceStore,
    digest: Sha256Digest,
) -> Result<ModelResponse, CumulativePlatformError> {
    let mut response: ModelResponse = read_evidence_json(evidence, digest)?;
    validate_incomplete_tool_call_shape(&response)?;
    for fragment in &mut response.incomplete_tool_calls {
        let bytes = evidence.read_verified(
            fragment.arguments_sha256,
            fragment.arguments_bytes,
            MAX_MODEL_INPUT_OBJECT_BYTES,
        )?;
        fragment.arguments = String::from_utf8(bytes)
            .map_err(|_| CumulativePlatformError::InvalidIncompleteToolCallEvidence)?;
        if fragment.arguments_sha256 != Sha256Digest::hash(fragment.arguments.as_bytes()) {
            return Err(CumulativePlatformError::InvalidIncompleteToolCallEvidence);
        }
    }
    Ok(response)
}

pub fn validate_incomplete_tool_call_shape(
    response: &ModelResponse,
) -> Result<(), CumulativePlatformError> {
    match response.incomplete_tool_calls.as_slice() {
        [] => Ok(()),
        [fragment]
            if response.finish_reason == FinishReason::OutputLimit
                && response.message.tool_calls.is_empty()
                && !fragment.name.trim().is_empty()
                && fragment.arguments_bytes > 0
                && fragment.arguments_bytes <= MAX_MODEL_INPUT_OBJECT_BYTES
                && fragment.arguments_sha256 != zero_digest() =>
        {
            Ok(())
        }
        _ => Err(CumulativePlatformError::InvalidIncompleteToolCallEvidence),
    }
}
