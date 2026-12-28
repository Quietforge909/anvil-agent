//! Provider-neutral contracts for the local AI controller.

pub mod action;
pub mod artifact;
pub mod artifact_promote;
pub mod artifact_scan;
pub mod capability;
pub mod config;
pub mod digest;
pub mod id;
pub mod intake;
pub mod protocol;
pub mod process_timeout;
pub mod runtime;
pub mod secret;
pub mod text_search;
pub mod tool_interface;
pub mod tool_presentation;
pub mod tool_host_guidance;
pub mod tool_compact;
pub mod tool_wording_draft;
pub mod tool_numbered;
pub mod tool_schema;
pub mod tool_syntax_recovery;
pub mod web_access;

pub use action::RetrySafety;
pub use artifact::{
    ArtifactLifecycle, ArtifactVerification, DownloadCompleted, DownloadRequested,
    VerificationMethod, VerificationStatus,
};
pub use artifact_promote::{
    ArtifactPromotionError, attest_promoted_artifact, finalize_moved_artifact_snapshot,
    promote_artifact_snapshot,
};
pub use artifact_scan::{ArtifactScanError, scan_artifact_snapshot};
pub use capability::{
    CapabilityGrant, CapabilityName, CapabilitySet, CapabilitySetError, GrantBudget, ResourceId,
    ResourceScope,
};
pub use config::{ConfigError, ControllerConfig, OperationConfig, PlatformConfig, StateConfig};
pub use digest::{DigestParseError, Sha256Digest};
pub use id::{
    ActionAttemptId, ActionId, AttachmentId, BranchId, BrowserSessionId, CapsuleId, CausalReplanId,
    CheckpointId, CodingCampaignId, CompactionBlockId, CompactionId, CompletionAuditId,
    CompletionCandidateId, CompletionVerificationId, ConversationId, CorrelationId,
    CredentialHandleId, CredentialId, CurationLeaseId, DispositionId, DraftId, EventId,
    FailureObservationId, GoalId, IdempotencyKey, InboxEntryId, JobId, KnowledgeId, MemoryId,
    MemoryTopicId, MessageId, ModelTurnId, NotificationId, OwnerId, PlanId, PlanNodeId, ProfileId,
    ProjectId, RepairAttemptId, RepairProblemId, SessionId, StageIssueId, TaskId,
    TerminalSessionId, WorkbenchId, WorkerId, WorkerLeaseId, WorkingContextArtifactId,
    WorkspaceGrantId,
};
pub use intake::{
    ARTIFACT_MANIFEST_FORMAT_VERSION, ARTIFACT_PROMOTION_RECEIPT_FORMAT_VERSION,
    ArtifactFileReceipt, ArtifactManifest, ArtifactManifestEntry, ArtifactPromotionReceipt,
    ArtifactProvider, ArtifactRepositoryType, ArtifactSnapshotReceipt, ArtifactSource,
    CapacityDecision, CapacityProbeError, FilesystemCapacity, IntakeError, PromotionMethod,
    StorageBudget, StoragePlan, StorageTopology, plan_storage, probe_filesystem_capacity,
};
pub use protocol::{EgressPolicy, Locality, MessageEnvelope, ProducerIdentity, SchemaVersion};
pub use runtime::{
    ContentPart, FinishReason, HostedModelRequestAdmission, HostedModelUsageEvidence,
    IncompleteToolCall, InferenceMode, ModelAdapter, ModelIdentity, ModelIdentityError,
    ModelInvocationKind, ModelMessage, ModelOutputConstraint, ModelRequest, ModelRequestDraft,
    ModelRequestPreflight, ModelResponse, ModelRole, ReasoningEffort, SamplingParameters,
    SamplingParametersError, TokenUsage, ToolCallConstraint, ToolCallProposal, ToolDefinition,
    retained_model_tool_names,
};
pub use secret::{SecretAssessment, assess_secret_risk};
pub use tool_schema::{operation_argument_hint, ToolSchemaError, ToolSchemaLimits, ToolSchemaValidator};

pub mod tool_owned_state;
