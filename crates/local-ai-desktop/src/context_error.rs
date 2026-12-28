//! Portable context failures. Compatibility runners preserve their original
//! error variants and messages when converting these at the application edge.
#[derive(Debug, thiserror::Error)]
pub enum ContextError {
    #[error("shared owner/project memory could not be prepared: {0}")]
    PersistentMemory(String),
    #[error("background semantic compactor failed admission or startup: {0}")]
    BackgroundSemanticCompactor(String),
    #[error("the exact model preflight failed: {0}")]
    ModelPreflight(String),
    #[error("background context is not bound to the current goal, plan, and retained continuation")]
    InvalidBackgroundContext,
    #[error("the cumulative model turn has invalid identity, timing, tool, or plan bindings")]
    InvalidModelTurn,
    #[error("an incomplete model tool call has invalid or unavailable durable argument evidence")]
    InvalidIncompleteToolCallEvidence,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Memory(#[from] local_ai_memory::MemoryStoreError),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error(transparent)]
    Context(#[from] local_ai_memory::ContextCompileError),
    #[error(transparent)]
    ProjectSource(#[from] local_ai_project::ProjectSourceError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
