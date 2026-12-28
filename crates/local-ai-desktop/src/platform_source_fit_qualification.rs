//! Compatibility entry point; the native desktop owns the exact fitter.
use super::{CumulativePlatformError, EvidenceStore};
use local_ai_memory::{ExactModelMessageTokenCounter, RoleSeparatedContextPackRequest};
use serde_json::Value;
pub fn measure_retained_source_fit<C: ExactModelMessageTokenCounter>(
    original: &RoleSeparatedContextPackRequest,
    counter: &C,
    evidence: &EvidenceStore,
    margin_bytes: usize,
) -> Result<Value, CumulativePlatformError> {
    Ok(
        crate::context_source_fit::measure_retained_source_fit(
            original,
            counter,
            evidence,
            margin_bytes,
        )?,
    )
}
