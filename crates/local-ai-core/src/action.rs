use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrySafety {
    /// Repeating with the same idempotency identity cannot add a new effect.
    Idempotent,
    /// The prior result must be reconciled before another attempt is allowed.
    RequiresReconciliation,
}

impl RetrySafety {
    #[must_use]
    pub const fn permits_explicit_recovery(self) -> bool {
        matches!(self, Self::Idempotent)
    }
}
