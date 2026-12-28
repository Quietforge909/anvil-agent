use local_ai_core::Sha256Digest;
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ResearchRuntimeReceiptError {
    #[error("invalid research runtime receipt: {0}")]
    Invalid(&'static str),
    #[error("research runtime receipt serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

pub(crate) fn digest_json<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Sha256Digest, ResearchRuntimeReceiptError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

pub(crate) const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}
