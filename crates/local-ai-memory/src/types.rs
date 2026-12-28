use local_ai_core::{
    AttachmentId, BranchId, CapsuleId, CompactionBlockId, CompactionId, ConversationId,
    CurationLeaseId, DispositionId, EventId, GoalId, InboxEntryId, KnowledgeId, MemoryId,
    MemoryTopicId, MessageId, OwnerId, PlanId, ProfileId, ProjectId, Sha256Digest, TaskId,
    WorkingContextArtifactId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryScope {
    Conversation,
    Task,
    Project,
    Profile,
    OwnerGlobal,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    Preference,
    Fact,
    Decision,
    Constraint,
    Procedure,
    Hypothesis,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryAuthority {
    OwnerExplicit,
    OwnerCorrection,
    ControllerObserved,
    ModelProposal,
    ExternalUntrusted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryAdmission {
    Candidate,
    Recallable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryVerification {
    Hypothesis,
    Unverified,
    Verified,
    OwnerApproved,
    Disputed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryLifecycle {
    Current,
    Superseded,
    Rejected,
    Expired,
    Deleted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryState {
    pub admission: MemoryAdmission,
    pub verification: MemoryVerification,
    pub lifecycle: MemoryLifecycle,
}

impl MemoryState {
    pub const MODEL_CANDIDATE: Self = Self {
        admission: MemoryAdmission::Candidate,
        verification: MemoryVerification::Hypothesis,
        lifecycle: MemoryLifecycle::Current,
    };

    pub const EXTERNAL_CANDIDATE: Self = Self {
        admission: MemoryAdmission::Candidate,
        verification: MemoryVerification::Unverified,
        lifecycle: MemoryLifecycle::Current,
    };

    pub const OWNER_APPROVED: Self = Self {
        admission: MemoryAdmission::Recallable,
        verification: MemoryVerification::OwnerApproved,
        lifecycle: MemoryLifecycle::Current,
    };

    pub const CONTROLLER_VERIFIED: Self = Self {
        admission: MemoryAdmission::Recallable,
        verification: MemoryVerification::Verified,
        lifecycle: MemoryLifecycle::Current,
    };

    #[must_use]
    pub const fn is_recallable(self) -> bool {
        matches!(self.admission, MemoryAdmission::Recallable)
            && matches!(self.lifecycle, MemoryLifecycle::Current)
            && !matches!(self.verification, MemoryVerification::Disputed)
    }
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    OwnerMessage,
    ModelProposal,
    ControllerEvidence,
    ToolEvidence,
    WebSnapshot,
    DocumentAttachment,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContextScope {
    pub owner_id: OwnerId,
    pub profile_id: Option<ProfileId>,
    pub project_id: Option<ProjectId>,
    pub conversation_id: Option<ConversationId>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimApplicability {
    pub task_id: Option<TaskId>,
    pub branch_id: Option<BranchId>,
    pub workspace_revision: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryControls {
    pub owner_id: OwnerId,
    pub profile_id: Option<ProfileId>,
    pub version: u64,
    pub recall_enabled: bool,
    pub proposals_enabled: bool,
    pub updated_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryControlsUpdate {
    pub owner_id: OwnerId,
    pub profile_id: Option<ProfileId>,
    pub expected_version: u64,
    pub expected_integrity_sha256: Sha256Digest,
    pub recall_enabled: bool,
    pub proposals_enabled: bool,
    pub event_id: EventId,
    pub occurred_at_ms: i64,
}

/// Owner-scoped logical storage ceiling for durable memory and derived context.
///
/// The ceiling deliberately excludes raw chat, repositories, model artifacts,
/// uploads, derived search indexes, logs, RAM, and VRAM.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStorageQuota {
    pub owner_id: OwnerId,
    #[schemars(range(min = 1))]
    pub version: u64,
    #[schemars(range(min = 1_073_741_824_u64, max = 1_649_267_441_664_u64))]
    pub limit_bytes: u64,
    pub updated_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// Compare-and-swap update of an owner's durable-memory storage ceiling.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStorageQuotaUpdate {
    pub owner_id: OwnerId,
    #[schemars(range(min = 1))]
    pub expected_version: u64,
    pub expected_integrity_sha256: Sha256Digest,
    #[schemars(range(min = 1_073_741_824_u64, max = 1_649_267_441_664_u64))]
    pub limit_bytes: u64,
    pub event_id: EventId,
    pub occurred_at_ms: i64,
}

/// Deterministic logical usage. Projection indexes and raw source chat are not
/// counted, so this is intentionally different from the `SQLite` file size.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStorageUsage {
    pub owner_id: OwnerId,
    pub memory_bytes: u64,
    pub new_knowledge_bytes: u64,
    pub control_bytes: u64,
    pub continuation_bytes: u64,
    pub compressed_working_context_bytes: u64,
    pub total_counted_bytes: u64,
    pub quota: MemoryStorageQuota,
    pub remaining_bytes: u64,
    pub over_quota: bool,
    pub measured_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurationPolicy {
    pub minimum_owner_messages: u32,
    pub idle_interval_ms: u64,
    pub lease_duration_ms: u64,
    pub maximum_messages_per_batch: u32,
    pub candidate_ttl_ms: u64,
}

/// Untrusted context that entered a conversation outside its owner-authored
/// message history. Recording this exposure does not retain the external
/// content; it binds the exact source identity and digest needed to prevent
/// automatic conversational curation from laundering that content into
/// durable memory.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalContextKind {
    Web,
    Mcp,
    Browser,
    Attachment,
    ImportedDocument,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalContextExposureCreate {
    pub exposure_id: EventId,
    pub authorizing_owner_id: OwnerId,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub context_kind: ExternalContextKind,
    pub source_id: String,
    pub source_sha256: Sha256Digest,
    pub observed_at_ms: i64,
    pub recorded_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalContextExposure {
    pub exposure_id: EventId,
    pub authorizing_owner_id: OwnerId,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub context_kind: ExternalContextKind,
    pub source_id: String,
    pub source_sha256: Sha256Digest,
    pub observed_at_ms: i64,
    pub recorded_at_ms: i64,
    pub prior_curation_event_seq: u64,
    pub integrity_sha256: Sha256Digest,
}

/// Whether exact attachment bytes may enter model context after verification.
///
/// Both modes remain external, untrusted data. `MetadataOnly` retains identity
/// and provenance but never exposes opaque bytes to the model.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnAttachmentContentMode {
    UntrustedUtf8,
    MetadataOnly,
}

/// Owner-authorized request to bind one payload to one already-retained owner
/// message. Payload bytes are supplied separately and never serialized into the
/// memory database.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TurnAttachmentDraft {
    pub attachment_id: AttachmentId,
    pub exposure_id: EventId,
    pub authorizing_owner_id: OwnerId,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub message_id: MessageId,
    pub original_name: String,
    pub relative_path: String,
    pub media_type: String,
    pub declared_bytes: u64,
    pub observed_at_ms: i64,
    pub recorded_at_ms: i64,
}

/// Immutable manifest for one exact, content-addressed turn attachment.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TurnAttachmentManifest {
    pub attachment_id: AttachmentId,
    pub exposure_id: EventId,
    pub authorizing_owner_id: OwnerId,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub message_id: MessageId,
    pub original_name: String,
    pub relative_path: String,
    pub media_type: String,
    pub content_mode: TurnAttachmentContentMode,
    pub object_sha256: Sha256Digest,
    pub object_bytes: u64,
    pub observed_at_ms: i64,
    pub recorded_at_ms: i64,
    /// Always false. An attachment is data and cannot authorize an action.
    pub grants_capability: bool,
    pub integrity_sha256: Sha256Digest,
}

impl Default for CurationPolicy {
    fn default() -> Self {
        Self {
            minimum_owner_messages: 2,
            idle_interval_ms: 120_000,
            lease_duration_ms: 900_000,
            maximum_messages_per_batch: 40,
            candidate_ttl_ms: 45 * 24 * 60 * 60 * 1_000,
        }
    }
}

/// Which authoritative conversation records form a curation batch. Legacy
/// claims retain their all-message prefix; new owner batches bound the number
/// of owner records regardless of intervening assistant or tool activity.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurationSourceSelection {
    #[default]
    AllMessages,
    OwnerMessages,
}

impl CurationSourceSelection {
    #[allow(clippy::trivially_copy_pass_by_ref)] // Serde's skip_serializing_if requires a borrowed field.
    pub(crate) const fn is_all_messages(&self) -> bool {
        matches!(self, Self::AllMessages)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurationLease {
    pub lease_id: CurationLeaseId,
    pub conversation_id: ConversationId,
    pub scope: ContextScope,
    pub after_seq: u64,
    pub through_seq: u64,
    #[serde(
        default,
        skip_serializing_if = "CurationSourceSelection::is_all_messages"
    )]
    pub source_selection: CurationSourceSelection,
    pub claimed_at_ms: i64,
    pub expires_at_ms: i64,
    pub messages: Vec<MessageRecord>,
}

/// The retained terminal event for one exact curation claim. An active claim
/// has no terminal, even when its deadline has elapsed but expiry is not recorded.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurationLeaseTerminalKind {
    Released,
    Settled,
    Expired,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurationLeaseTerminal {
    pub event_id: EventId,
    pub kind: CurationLeaseTerminalKind,
    pub occurred_at_ms: i64,
}

/// Read-only recovery of a claim and its original, source-verified batch.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurationLeaseInspection {
    pub lease: CurationLease,
    pub claimed_event_id: EventId,
    pub terminal: Option<CurationLeaseTerminal>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurationRelation {
    New,
    Reinforce,
    Update,
    Dispute,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurationProposal {
    pub topic_key: String,
    pub relation: CurationRelation,
    pub scope_kind: MemoryScope,
    pub kind: MemoryKind,
    pub content: String,
    pub source_message_ids: Vec<MessageId>,
    pub confidence_micros: u32,
    pub importance_micros: u32,
    pub confidence_reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryTopic {
    pub topic_id: MemoryTopicId,
    pub topic_key: String,
    pub scope_kind: MemoryScope,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub current_memory: MemoryRevisionRef,
    pub pending_memory: Option<MemoryRevisionRef>,
    pub recurrence_count: u64,
    pub independent_conversation_count: u64,
    pub explicit_owner: bool,
    pub lifecycle: MemoryLifecycle,
    pub created_at_ms: i64,
    pub last_reinforced_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryTopicReviewDecision {
    AcceptPending,
    RetainCurrent,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryTopicReview {
    pub topic_id: MemoryTopicId,
    pub expected_topic_integrity_sha256: Sha256Digest,
    pub expected_current: MemoryRevisionRef,
    pub expected_pending: MemoryRevisionRef,
    pub decision: MemoryTopicReviewDecision,
    pub authorizing_owner_id: OwnerId,
    pub event_id: EventId,
    pub occurred_at_ms: i64,
}

/// Scope and hard output limits for the standing hot-topic index.
///
/// The index contains no memory claim text. It lets a model select an exact
/// current topic handle whose detail can then be loaded through the normal
/// scope, lifecycle, time, and provenance checks.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HotTopicManifestRequest {
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub applicable_at_ms: i64,
    #[schemars(range(min = 1, max = 200))]
    pub maximum_entries: u32,
    #[schemars(range(min = 1, max = 25_600))]
    pub maximum_utf8_bytes: u32,
}

/// One content-free topic pointer in a hot-topic manifest.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HotTopicManifestEntry {
    pub topic_id: MemoryTopicId,
    #[schemars(length(min = 1, max = 128))]
    pub topic_key: String,
    pub topic_integrity_sha256: Sha256Digest,
    pub memory: MemoryRevisionRef,
    pub kind: MemoryKind,
    pub scope_kind: MemoryScope,
    pub authority: MemoryAuthority,
    pub verification: MemoryVerification,
    pub scope_distance: u8,
    pub recurrence_count: u64,
    pub last_reinforced_at_ms: i64,
}

/// Deterministic, bounded, advisory topic index plus its exact source handles.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HotTopicManifest {
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub applicable_at_ms: i64,
    #[schemars(range(min = 1, max = 200))]
    pub maximum_entries: u32,
    #[schemars(range(min = 1, max = 25_600))]
    pub maximum_utf8_bytes: u32,
    #[schemars(length(max = 200))]
    pub entries: Vec<HotTopicManifestEntry>,
    pub candidate_entry_count: u64,
    pub omitted_entry_count: u64,
    #[schemars(length(max = 25_600))]
    pub rendered_index: String,
    pub rendered_utf8_bytes: u32,
    pub source_set_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
    pub advisory_only: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordSource {
    pub source_type: SourceType,
    pub source_id: String,
    pub source_sha256: Sha256Digest,
    pub provenance: String,
}

/// Exact owner-authorized request to remove one source revision from future
/// memory and New Knowledge use.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceDeletionRequest {
    pub operation_id: EventId,
    pub authorizing_owner_id: OwnerId,
    pub source_type: SourceType,
    pub source_id: String,
    pub source_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

/// Immutable, non-content receipt for one atomic source-deletion operation.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceDeletionReceipt {
    pub operation_id: EventId,
    pub authorizing_owner_id: OwnerId,
    pub source_type: SourceType,
    pub source_id: String,
    pub source_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
    pub memory_rewritten: u64,
    pub memory_deleted: u64,
    pub knowledge_rewritten: u64,
    pub knowledge_deleted: u64,
    pub integrity_sha256: Sha256Digest,
}

/// Exact owner-authorized request to purge one retained conversation.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationDeletionRequest {
    pub operation_id: EventId,
    pub authorizing_owner_id: OwnerId,
    pub conversation_id: ConversationId,
    pub expected_conversation_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

/// Typed row counts retained without preserving deleted conversation content.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationDeletionCounts {
    pub turn_attachments: u64,
    pub messages: u64,
    pub branches: u64,
    pub inbox_entries: u64,
    pub dispositions: u64,
    pub time_contexts: u64,
    pub external_context_exposures: u64,
    pub curation_events: u64,
    pub topic_observations: u64,
    pub topics_removed: u64,
    pub capsules: u64,
    pub compactions: u64,
    pub working_context_artifacts: u64,
    pub retrieval_audits: u64,
    pub memory_heads_deleted: u64,
    pub knowledge_heads_deleted: u64,
    pub source_memory_rewritten: u64,
    pub source_memory_deleted: u64,
    pub source_knowledge_rewritten: u64,
    pub source_knowledge_deleted: u64,
}

/// Immutable non-content receipt for an atomic conversation purge.
///
/// Evidence digests are garbage-collection candidates, not proof that a
/// possibly shared content-addressed object was physically removed.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationDeletionReceipt {
    pub operation_id: EventId,
    pub authorizing_owner_id: OwnerId,
    pub conversation_id: ConversationId,
    pub deleted_conversation_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
    pub counts: ConversationDeletionCounts,
    pub purged_source_set_sha256: Sha256Digest,
    #[schemars(length(max = 4096))]
    pub evidence_gc_candidates: Vec<Sha256Digest>,
    pub database_secure_delete: bool,
    pub fts_secure_delete: bool,
    pub vacuum_recommended: bool,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionPolicy {
    pub expires_at_ms: Option<i64>,
    pub delete_when_all_sources_deleted: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRevisionRef {
    pub memory_id: MemoryId,
    pub version: u64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeRevisionRef {
    pub knowledge_id: KnowledgeId,
    pub version: u64,
    pub integrity_sha256: Sha256Digest,
}

/// Model-mediated transformation applied to exact retained parent revisions.
/// The operation remains advisory and cannot raise the child's authority.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DerivationKind {
    Consolidation,
    Summary,
    Reflection,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "domain", content = "revision")]
pub enum DerivationParent {
    Memory(MemoryRevisionRef),
    NewKnowledge(KnowledgeRevisionRef),
}

/// Exact ancestry for one derived memory or New Knowledge revision.
///
/// The ordered parent list, operation identity, and observation time are part
/// of the child record's integrity digest. Parent text is not duplicated.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DerivationSpec {
    pub derivation_id: EventId,
    pub kind: DerivationKind,
    pub parents: Vec<DerivationParent>,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryDraft {
    pub memory_id: MemoryId,
    pub expected_prior: Option<MemoryRevisionRef>,
    pub scope_kind: MemoryScope,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub kind: MemoryKind,
    pub content: String,
    pub sources: Vec<RecordSource>,
    pub provenance: String,
    #[serde(default)]
    pub derivation: Option<DerivationSpec>,
    pub authority: MemoryAuthority,
    pub created_at_ms: i64,
    pub observed_at_ms: i64,
    pub valid_from_ms: Option<i64>,
    pub valid_until_ms: Option<i64>,
    pub retention: RetentionPolicy,
    pub supersedes: Option<MemoryRevisionRef>,
    pub corrects: Option<MemoryRevisionRef>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRecord {
    pub memory_id: MemoryId,
    pub version: u64,
    pub scope_kind: MemoryScope,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub kind: MemoryKind,
    pub content: String,
    pub sources: Vec<RecordSource>,
    pub provenance: String,
    #[serde(default)]
    pub derivation: Option<DerivationSpec>,
    pub authority: MemoryAuthority,
    pub state: MemoryState,
    pub created_at_ms: i64,
    pub observed_at_ms: i64,
    pub valid_from_ms: Option<i64>,
    pub valid_until_ms: Option<i64>,
    pub retention: RetentionPolicy,
    pub supersedes: Option<MemoryRevisionRef>,
    pub corrects: Option<MemoryRevisionRef>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeDraft {
    pub knowledge_id: KnowledgeId,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub kind: MemoryKind,
    pub content: String,
    pub sources: Vec<RecordSource>,
    pub provenance: String,
    #[serde(default)]
    pub derivation: Option<DerivationSpec>,
    pub created_at_ms: i64,
    pub observed_at_ms: i64,
    pub valid_from_ms: Option<i64>,
    pub valid_until_ms: Option<i64>,
    pub retention: RetentionPolicy,
    pub supersedes: Option<KnowledgeRevisionRef>,
    pub corrects: Option<KnowledgeRevisionRef>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeRecord {
    pub knowledge_id: KnowledgeId,
    pub version: u64,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub kind: MemoryKind,
    pub content: String,
    pub sources: Vec<RecordSource>,
    pub provenance: String,
    #[serde(default)]
    pub derivation: Option<DerivationSpec>,
    pub authority: MemoryAuthority,
    pub state: MemoryState,
    pub created_at_ms: i64,
    pub observed_at_ms: i64,
    pub valid_from_ms: Option<i64>,
    pub valid_until_ms: Option<i64>,
    pub retention: RetentionPolicy,
    pub supersedes: Option<KnowledgeRevisionRef>,
    pub corrects: Option<KnowledgeRevisionRef>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryTransition {
    pub memory_id: MemoryId,
    pub expected_version: u64,
    pub expected_integrity_sha256: Sha256Digest,
    pub expected_state: MemoryState,
    pub new_state: MemoryState,
    pub authorizing_owner_id: OwnerId,
    pub event_id: EventId,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeTransition {
    pub knowledge_id: KnowledgeId,
    pub expected_version: u64,
    pub expected_integrity_sha256: Sha256Digest,
    pub expected_state: MemoryState,
    pub new_state: MemoryState,
    pub authorizing_owner_id: OwnerId,
    pub event_id: EventId,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationCreate {
    pub conversation_id: ConversationId,
    pub initial_branch_id: BranchId,
    pub scope: ContextScope,
    pub temporary: bool,
    pub contribution_enabled: bool,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationRecord {
    pub conversation_id: ConversationId,
    pub initial_branch_id: BranchId,
    pub scope: ContextScope,
    pub temporary: bool,
    pub contribution_enabled: bool,
    pub created_at_ms: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    Owner,
    Assistant,
    Tool,
    Controller,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NewMessage {
    pub message_id: MessageId,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub role: MessageRole,
    pub content: String,
    pub occurred_at_ms: i64,
    pub parent_message_id: Option<MessageId>,
    pub retry_of_message_id: Option<MessageId>,
    pub edit_of_message_id: Option<MessageId>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MessageRecord {
    pub seq: u64,
    pub message_id: MessageId,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub role: MessageRole,
    pub content: String,
    pub occurred_at_ms: i64,
    pub parent_message_id: Option<MessageId>,
    pub retry_of_message_id: Option<MessageId>,
    pub edit_of_message_id: Option<MessageId>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MessagePage {
    pub messages: Vec<MessageRecord>,
    pub next_after_seq: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionBlockKind {
    Instruction,
    Goal,
    Decision,
    Evidence,
    OpenLoop,
    Conversation,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionFidelity {
    Exact,
    Derived,
}

/// Model/controller proposal for one typed block. The controller replaces the
/// message IDs with exact immutable source references before publication.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionBlockDraft {
    pub block_id: CompactionBlockId,
    pub kind: CompactionBlockKind,
    pub fidelity: CompactionFidelity,
    #[schemars(length(min = 1, max = 1_048_576))]
    pub content: String,
    #[schemars(length(min = 1, max = 500))]
    pub source_message_ids: Vec<MessageId>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionMessageRef {
    pub message_id: MessageId,
    pub seq: u64,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionBlock {
    pub block_id: CompactionBlockId,
    pub kind: CompactionBlockKind,
    pub fidelity: CompactionFidelity,
    pub content: String,
    pub sources: Vec<CompactionMessageRef>,
    pub source_started_at_ms: i64,
    pub source_ended_at_ms: i64,
    pub source_set_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionRevisionRef {
    pub compaction_id: CompactionId,
    pub version: u64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionDraft {
    pub compaction_id: CompactionId,
    pub expected_previous: Option<CompactionRevisionRef>,
    pub scope: ContextScope,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    #[schemars(range(min = 1))]
    pub through_seq: u64,
    #[schemars(length(min = 1, max = 128))]
    pub blocks: Vec<CompactionBlockDraft>,
    pub created_at_ms: i64,
}

/// Immutable derived view over exact raw messages. Raw messages remain the
/// authoritative history and every block can be regenerated from its handles.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionRevision {
    pub compaction_id: CompactionId,
    #[schemars(range(min = 1))]
    pub version: u64,
    pub previous: Option<CompactionRevisionRef>,
    pub scope: ContextScope,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    #[schemars(range(min = 1))]
    pub through_seq: u64,
    #[schemars(length(min = 1, max = 128))]
    pub blocks: Vec<CompactionBlock>,
    #[schemars(range(min = 1))]
    pub source_message_count: u64,
    pub source_set_sha256: Sha256Digest,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
    pub advisory_only: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkingContextArtifactKind {
    ConversationArchive,
    ProjectCheckpoint,
    TaskCheckpoint,
    RetrievalCache,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkingContextArtifactStatus {
    Active,
    Expired,
    Evicted,
    Corrupt,
    Deleted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkingContextSourceDomain {
    Message,
    Compaction,
    Capsule,
    Evidence,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingContextSourceRef {
    pub domain: WorkingContextSourceDomain,
    #[schemars(length(min = 1, max = 128))]
    pub source_id: String,
    pub version: Option<u64>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingContextArtifactDraft {
    pub artifact_id: WorkingContextArtifactId,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub kind: WorkingContextArtifactKind,
    #[schemars(length(min = 1, max = 4_194_304))]
    pub content: String,
    #[schemars(length(min = 1, max = 128))]
    pub sources: Vec<WorkingContextSourceRef>,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingContextArtifact {
    pub artifact_id: WorkingContextArtifactId,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub kind: WorkingContextArtifactKind,
    pub status: WorkingContextArtifactStatus,
    #[schemars(length(min = 1, max = 128))]
    pub sources: Vec<WorkingContextSourceRef>,
    pub source_set_sha256: Sha256Digest,
    pub content_sha256: Sha256Digest,
    pub compressed_sha256: Sha256Digest,
    #[schemars(range(min = 1, max = 4_194_304))]
    pub original_utf8_bytes: u64,
    #[schemars(range(min = 1, max = 4_259_840))]
    pub compressed_bytes: u64,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingContextArtifactTransition {
    pub artifact_id: WorkingContextArtifactId,
    pub expected_integrity_sha256: Sha256Digest,
    pub expected_status: WorkingContextArtifactStatus,
    pub new_status: WorkingContextArtifactStatus,
    pub event_id: EventId,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BranchRecord {
    pub branch_id: BranchId,
    pub conversation_id: ConversationId,
    pub parent_branch_id: Option<BranchId>,
    pub forked_from_message_id: Option<MessageId>,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionKind {
    AnswerOnly,
    AmendActive,
    ReplaceActive,
    RetainLater,
    Control,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InboxEntry {
    pub inbox_entry_id: InboxEntryId,
    pub source_message_id: MessageId,
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub enqueued_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Disposition {
    pub disposition_id: DispositionId,
    pub inbox_entry_id: InboxEntryId,
    pub kind: DispositionKind,
    pub goal_id: Option<GoalId>,
    pub plan_id: Option<PlanId>,
    pub plan_revision: Option<u64>,
    pub occurred_at_ms: i64,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaterWorkItem {
    pub source_message: MessageRecord,
    pub inbox_entry: InboxEntry,
    pub disposition: Disposition,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaterWorkPage {
    pub items: Vec<LaterWorkItem>,
    pub next_after_seq: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionBoundFile {
    pub relative_path: String,
    pub workspace_revision: String,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceReference {
    pub evidence_id: String,
    pub sha256: Sha256Digest,
    pub bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveTaskState {
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub immutable_goal: String,
    pub active_plan_id: PlanId,
    pub plan_revision: u64,
    pub accepted_steps: Vec<String>,
    pub pending_steps: Vec<String>,
    pub workspace_revision: String,
    pub important_files: Vec<RevisionBoundFile>,
    pub evidence: Vec<EvidenceReference>,
    pub failed_checks: Vec<String>,
    pub unresolved_actions: Vec<String>,
    pub open_drafts: Vec<String>,
    pub background_processes: Vec<String>,
    pub remaining_budgets: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleDraft {
    pub capsule_id: CapsuleId,
    pub scope: ContextScope,
    pub conversation_id: ConversationId,
    pub task_state: ActiveTaskState,
    pub expected_previous_capsule: Option<CapsuleId>,
    pub expected_previous_workspace_revision: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleHead {
    pub capsule_id: CapsuleId,
    pub version: u64,
    pub scope: ContextScope,
    pub conversation_id: ConversationId,
    pub task_state: ActiveTaskState,
    pub previous_capsule: Option<CapsuleId>,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalQuery {
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub text: String,
    pub limit: u32,
    pub applicable_at_ms: i64,
    pub include_memory: bool,
    pub include_new_knowledge: bool,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalDomain {
    Memory,
    NewKnowledge,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalExplanation {
    pub domain: RetrievalDomain,
    pub scope_kind: Option<MemoryScope>,
    pub matched_scope: ContextScope,
    pub matched_applicability: ClaimApplicability,
    pub sources: Vec<RecordSource>,
    #[serde(default)]
    pub derivation: Option<DerivationSpec>,
    pub rank_micros: i64,
    pub scope_distance: u8,
    pub observed_at_ms: i64,
    pub valid_from_ms: Option<i64>,
    pub valid_until_ms: Option<i64>,
    pub advisory_only: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalHit {
    pub stable_id: String,
    pub version: u64,
    pub kind: MemoryKind,
    pub content: String,
    pub authority: MemoryAuthority,
    pub integrity_sha256: Sha256Digest,
    pub explanation: RetrievalExplanation,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TimeContext {
    pub observed_utc_ms: i64,
    pub owner_local_civil: String,
    pub owner_iana_zone: String,
    pub owner_utc_offset_seconds: i32,
    pub session_started_at_ms: i64,
    pub previous_owner_interaction_at_ms: Option<i64>,
    pub previous_owner_gap: Option<String>,
}
