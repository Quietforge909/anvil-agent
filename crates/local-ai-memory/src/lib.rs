//! Controller-owned durable memory, conversation history, and context assembly.

mod attempt;
mod coding_bridge;
mod completion;
mod context;
mod coordination;
mod delivery;
mod experience;
mod pressure;
mod read_plan;
mod retrieval;
mod scheduler;
mod secret;
mod stage_issue;
mod store;
mod support;
mod time;
mod types;
mod worker;

pub use attempt::{
    ActionResultEvidenceCursor, ActionResultEvidencePage,
    ActionAttempt, ActionAttemptDraft, ActionAttemptEvent, ActionAttemptExecutionAuthority,
    ActionAttemptExecutionPin, ActionAttemptHead, ActionAttemptModelOrigin, ModelActionLeaseHandoff,
    ActionAttemptPreparation, ActionAttemptPreparationReceipt, ActionAttemptRetrySafety,
    ActionAttemptState, ActionAttemptTransition, ActionAttemptTransitionReceipt,
};
pub use coding_bridge::{DurableCodingAuditConfig, DurableCodingQualificationObserver};
pub use completion::{
    BoundCompletionAuditGenerationTurnPreparation,
    BoundCompletionAuditGenerationTurnPreparationReceipt, BoundCompletionAuditPreparation,
    BoundCompletionAuditPreparationReceipt, CompletionAuditDisposition,
    CompletionAuditGenerationTurn, CompletionAuditGenerationTurnDraft,
    CompletionAuditGenerationTurnPreparation, CompletionAuditGenerationTurnPreparationReceipt,
    CompletionAuditPreparation, CompletionAuditPreparationReceipt, CompletionAuditReplayState,
    CompletionAuditRequest, CompletionAuditRequestDraft, CompletionAuditResult,
    CompletionAuditSettlement, CompletionCandidate, CompletionCandidateDraft,
    CompletionVerification, CompletionVerificationDraft, RepairAttempt, RepairEventKind,
    RepairProblem, RepairProblemDraft, RepairProblemEvent, RepairProblemHead, RepairProblemKind,
    RepairProblemState,
};
pub use context::{
    BalancedContextPolicy, CompiledContext, CompiledRoleSeparatedContext, ContextCompileError,
    ContextCompiler, ContextItem, ContextItemClass, ContextPackRequest, ContextPromptScope,
    ContextRepresentation, ContextTurnKind, ExactModelMessageTokenCounter,
    ExactModelRequestTokenCounter, ExactTokenCounter, PackedContextItem, RecentToolHistoryPacking,
    RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest,
};
pub use coordination::{
    MAX_OWNER_OBJECTIVE_BYTES,
    ActiveGoalHead, CausalMaterialChangeKind, CausalPlanAmendment, CausalPlanAmendmentReceipt,
    CausalReplan, CausalReplanDraft, DurableGoal, DurableGoalDraft, GoalPlanStart,
    GoalPlanStartReceipt, PlanAmendment, PlanAmendmentReceipt, PlanHead, PlanNodeDefinition,
    PlanNodeEvent, PlanNodeHead, PlanNodeKind, PlanNodeStatus, PlanNodeTransition,
    PlanNodeTransitionReceipt, PlanRevision, PlanRevisionDraft, PlanToolFocus,
    PlanVerificationEvidence,
};
pub use delivery::{
    DeliveryProfileBinding, DeliveryProfileEvent, DeliveryProfileHead, DeliveryProfileSelection,
    DeliveryProfileSelectionReceipt, ModelDeliveryProfile,
};
pub use experience::{
    ExperienceContent, ExperienceDraft, ExperienceError, decode_experience_content,
};
pub use pressure::{
    PressureClass, PressureCounters, PressureDispatchDecision, PressureDispatchReason,
    PressureObservation, PressureObservationDraft, PressurePolicy, PressureReceipt, PressureState,
    PressureTransition,
};
pub use read_plan::{
    MemoryBudgetTier, MemoryPlane, MemoryReadIntent, MemoryReadPlan, MemoryReadPlanError,
    MemoryReadPlanPolicy, MemoryReadPlanProposal, MemoryReadPlanRequest, MemorySearchProposal,
    validate_memory_read_plan,
};
pub use retrieval::{
    AuditedRetrieval, FusedRetrieval, RetrievalAngleAudit, RetrievalAudit, RetrievalAuditRequest,
    RetrievalCandidateRef, RetrievalExclusion, RetrievalExclusionReason, RetrievalFusionError,
    RetrievalFusionPolicy, RetrievalSelection, RetrievalSourceHandle,
    SearchProjectionRebuildReceipt, fuse_retrieval_queries,
};
pub use scheduler::{
    AutomaticToolLoadBinding, AutomaticToolCallDecoding,
    ControllerBoundActionEvidence, ControllerBoundAfterSuccessEvidence, HostedCampaignCostReport,
    LaterSuccessfulBackgroundModelActionQuery, ModelMemoryMaintenanceBinding,
    ModelMemoryMaintenanceExpiry, ModelMemoryMaintenanceExpiryReceipt, ModelMemoryMaintenanceKind,
    ModelPermitHead, ModelRuntimeDisposition, ModelTurnBinding, ModelTurnBindingDraft,
    ModelTurnConversationBinding, ModelTurnDispatch, ModelTurnDispatchBinding,
    ModelTurnDispatchBindingDraft, ModelTurnDispatchPreparation,
    ModelTurnDispatchPreparationReceipt, ModelTurnDispatchReceipt, ModelTurnEvent,
    ModelTurnEventKind, ModelTurnHead, ModelTurnOutcome, ModelTurnPreparation,
    ModelTurnPreparationReceipt, ModelTurnPriority, ModelTurnQuarantineRecovery, ModelTurnRequest,
    ModelTurnRequestDraft, ModelTurnSettlement, ModelTurnSettlementReceipt, ModelTurnStatus,
    ModelTurnSubmission, ModelTurnSubmissionReceipt, ModelTurnTerminalResult,
    ModelTurnTerminalResultDraft, ModelTurnTerminalSettlement, NestedModelTurnBinding,
    NestedModelTurnBindingDraft, NestedModelTurnPreparation, NestedModelTurnPreparationReceipt,
    NotificationAckEvent, NotificationAcknowledgement, NotificationDeliveryHead,
    NotificationEnvelope, NotificationEvent, NotificationKind, NotificationPage,
    NotificationSeverity, RetainedControllerBindingEvidence, SuccessfulBackgroundModelActionQuery,
    decode_controller_binding_evidence,
};
pub use secret::{SecretAssessment, assess_secret_risk};
pub use stage_issue::{
    StageIssue, StageIssueAuditCounts, StageIssueClassification, StageIssueDraft, StageIssueEffect,
    StageIssueEvent, StageIssueEventKind, StageIssueHead, StageIssuePhase, StageIssueReceipt,
    StageIssueSnapshot, StageIssueSourceKind, StageIssueTransition, StageIssueVerification,
};
pub use store::{
    LogicalIntegrityReport, MAX_COMPACTION_BLOCKS, MAX_COMPACTION_CONTENT_BYTES, MemoryStore,
    MemoryStoreError, MemoryStoreOptions, StoreIntegrityReport, WalCheckpointReport,
    MessageWindowAnchor, ReadOnlyMemoryView, VisibleMessageWindow,
};
pub use support::{
    BoundClaimSource, BoundSupportedClaim, ClaimCompletionAuthority, ClaimSupportAuthority,
    ClaimSupportError, ClaimSupportReceipt, GroundedAnswerDraft, SupportedClaimDraft,
    bind_claim_support,
};
pub use time::{
    MonotonicTimer, RelativeDate, ResolvedDateRange, TimeContextError, TimeContextInput,
    build_time_context, resolve_relative_date,
};
pub use types::{
    ActiveTaskState, BranchRecord, CapsuleDraft, CapsuleHead, ClaimApplicability, CompactionBlock,
    CompactionBlockDraft, CompactionBlockKind, CompactionDraft, CompactionFidelity,
    CompactionMessageRef, CompactionRevision, CompactionRevisionRef, ContextScope,
    ConversationCreate, ConversationDeletionCounts, ConversationDeletionReceipt,
    ConversationDeletionRequest, ConversationRecord, CurationLease, CurationLeaseInspection,
    CurationLeaseTerminal, CurationLeaseTerminalKind, CurationPolicy, CurationProposal,
    CurationRelation, CurationSourceSelection, DerivationKind, DerivationParent, DerivationSpec,
    Disposition, DispositionKind, EvidenceReference, ExternalContextExposure,
    ExternalContextExposureCreate, ExternalContextKind, HotTopicManifest, HotTopicManifestEntry,
    HotTopicManifestRequest, InboxEntry, KnowledgeDraft, KnowledgeRecord, KnowledgeRevisionRef,
    KnowledgeTransition, LaterWorkItem, LaterWorkPage, MemoryAdmission, MemoryAuthority,
    MemoryControls, MemoryControlsUpdate, MemoryDraft, MemoryKind, MemoryLifecycle, MemoryRecord,
    MemoryRevisionRef, MemoryScope, MemoryState, MemoryStorageQuota, MemoryStorageQuotaUpdate,
    MemoryStorageUsage, MemoryTopic, MemoryTopicReview, MemoryTopicReviewDecision,
    MemoryTransition, MemoryVerification, MessagePage, MessageRecord, MessageRole, NewMessage,
    RecordSource, RetentionPolicy, RetrievalDomain, RetrievalExplanation, RetrievalHit,
    RetrievalQuery, RevisionBoundFile, SourceDeletionReceipt, SourceDeletionRequest, SourceType,
    TimeContext, TurnAttachmentContentMode, TurnAttachmentDraft, TurnAttachmentManifest,
    WorkingContextArtifact, WorkingContextArtifactDraft, WorkingContextArtifactKind,
    WorkingContextArtifactStatus, WorkingContextArtifactTransition, WorkingContextSourceDomain,
    WorkingContextSourceRef,
};
pub use worker::{
    ExternalHandleOutcome, ExternalHandleReconciliation, WorkerCheckpoint, WorkerCheckpointCommit,
    WorkerCheckpointDraft, WorkerCheckpointReceipt, WorkerLane, WorkerLeaseClaim, WorkerLeaseEvent,
    WorkerLeaseEventKind, WorkerLeaseHead, WorkerLeaseReceipt, WorkerLeaseRelease,
    WorkerLeaseRenewal, WorkerLeaseStatus, WorkerLeaseHandoff, WorkerRegistration, WorkerRegistrationDraft,
};
