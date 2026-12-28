use crate::{
    ActiveTaskState, AuditedRetrieval, BranchRecord, CapsuleDraft, CapsuleHead, ClaimApplicability,
    CompactionBlock, CompactionBlockKind, CompactionDraft, CompactionFidelity,
    CompactionMessageRef, CompactionRevision, CompactionRevisionRef, ContextScope,
    ConversationCreate, ConversationDeletionCounts, ConversationDeletionReceipt,
    ConversationDeletionRequest, ConversationRecord, CurationLease, CurationPolicy,
    CurationProposal, CurationRelation, CurationSourceSelection, DerivationParent, DerivationSpec,
    Disposition, DispositionKind, ExternalContextExposure, ExternalContextExposureCreate,
    ExternalContextKind, HotTopicManifest, HotTopicManifestEntry, HotTopicManifestRequest,
    InboxEntry, KnowledgeDraft, KnowledgeRecord, KnowledgeRevisionRef, KnowledgeTransition,
    LaterWorkItem, LaterWorkPage, MemoryAdmission, MemoryAuthority, MemoryControls,
    MemoryControlsUpdate, MemoryDraft, MemoryKind, MemoryLifecycle, MemoryPlane, MemoryRecord,
    MemoryRevisionRef, MemoryScope, MemoryState, MemoryStorageQuota, MemoryStorageQuotaUpdate,
    MemoryStorageUsage, MemoryTopic, MemoryTopicReview, MemoryTopicReviewDecision,
    MemoryTransition, MemoryVerification, MessagePage, MessageRecord, MessageRole, NewMessage,
    RecordSource, RetentionPolicy, RetrievalAngleAudit, RetrievalAudit, RetrievalAuditRequest,
    RetrievalCandidateRef, RetrievalDomain, RetrievalExclusion, RetrievalExplanation, RetrievalHit,
    RetrievalQuery, RetrievalSelection, SearchProjectionRebuildReceipt, SourceDeletionReceipt,
    SourceDeletionRequest, SourceType, TimeContext, TimeContextInput, TurnAttachmentContentMode,
    TurnAttachmentDraft, TurnAttachmentManifest, WorkingContextArtifact,
    WorkingContextArtifactDraft, WorkingContextArtifactKind, WorkingContextArtifactStatus,
    WorkingContextArtifactTransition, WorkingContextSourceDomain, WorkingContextSourceRef,
    assess_secret_risk, build_time_context, experience::validate_experience_memory_draft,
    fuse_retrieval_queries,
};
use flate2::{Compression, GzBuilder, bufread::GzDecoder};
use local_ai_core::{
    AttachmentId, BranchId, CapsuleId, CompactionId, ConversationId, CurationLeaseId, EventId,
    InboxEntryId, KnowledgeId, MemoryId, MemoryTopicId, MessageId, OwnerId, ProfileId, ProjectId,
    Sha256Digest, TaskId, WorkingContextArtifactId,
};
use local_ai_store::EvidenceStore;
use rusqlite::{
    Connection, MAIN_DB, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use uuid::Uuid;

#[path = "store/curation_recovery.rs"]
mod curation_recovery;
#[path = "store/read_view.rs"]
mod read_view;
pub use read_view::{MessageWindowAnchor, ReadOnlyMemoryView, VisibleMessageWindow};

const APPLICATION_ID: i64 = 0x4c_41_49_35;
const SCHEMA_VERSION: i64 = 28;
const MAX_TURN_ATTACHMENT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_SERIALIZED_RECORD_BYTES: usize = MAX_RECORD_BYTES * 4;
const MAX_SOURCES: usize = 128;
const MAX_RETRIEVAL_LIMIT: u32 = 100;
const MAX_RETRIEVAL_ANGLES: usize = 8;
const MAX_HOT_TOPIC_MANIFEST_ENTRIES: u32 = 200;
const MAX_HOT_TOPIC_MANIFEST_BYTES: u32 = 25 * 1024;
const MAX_CURATION_BATCH_MESSAGES: u32 = 500;
const MAX_CURATION_INTERVAL_MS: u64 = 10 * 365 * 24 * 60 * 60 * 1_000;
/// Maximum blocks in one complete-prefix compaction revision.
pub const MAX_COMPACTION_BLOCKS: usize = 128;
const MAX_COMPACTION_SOURCES_PER_BLOCK: usize = 500;
/// Maximum combined block content in one compaction revision.
pub const MAX_COMPACTION_CONTENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORKING_CONTEXT_SOURCES: usize = 128;
const MAX_WORKING_CONTEXT_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORKING_CONTEXT_COMPRESSED_BYTES: usize = MAX_WORKING_CONTEXT_BYTES + 64 * 1024;
const WORKING_CONTEXT_GZIP_LEVEL: u32 = 6;
const DEFAULT_MEMORY_STORAGE_QUOTA_BYTES: u64 = 20 * 1024 * 1024 * 1024;
const MIN_MEMORY_STORAGE_QUOTA_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_MEMORY_STORAGE_QUOTA_BYTES: u64 = 1536 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CurationEventSource {
    message_id: MessageId,
    integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CurationEventPayload {
    lease_id: CurationLeaseId,
    conversation_id: ConversationId,
    after_seq: u64,
    through_seq: u64,
    #[serde(
        default,
        skip_serializing_if = "CurationSourceSelection::is_all_messages"
    )]
    source_selection: CurationSourceSelection,
    claimed_at_ms: i64,
    expires_at_ms: i64,
    sources: Vec<CurationEventSource>,
    settlement_sha256: Option<Sha256Digest>,
    topic_ids: Vec<MemoryTopicId>,
}

struct CurationCandidate {
    conversation_id: ConversationId,
    conversation: ConversationRecord,
    watermark_seq: i64,
    latest_seq: i64,
    last_activity_at_ms: i64,
}

struct StoredCurationState {
    conversation_id: String,
    watermark_seq: i64,
    latest_seq: i64,
    last_activity_at_ms: i64,
    lease_id: Option<String>,
    lease_claimed_at_ms: Option<i64>,
    lease_expires_at_ms: Option<i64>,
    lease_through_seq: Option<i64>,
}

struct StoredCurationEvent {
    event_id: String,
    conversation_id: String,
    lease_id: String,
    event_kind: String,
    occurred_at_ms: i64,
    payload_json: String,
}

struct StoredExternalContextExposureProjection {
    owner_id: String,
    conversation_id: String,
    branch_id: String,
    context_kind: String,
    source_id: String,
    source_sha256: Vec<u8>,
    observed_at_ms: i64,
    recorded_at_ms: i64,
    prior_curation_event_seq: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

struct StoredTurnAttachmentProjection {
    exposure_id: String,
    owner_id: String,
    conversation_id: String,
    branch_id: String,
    message_id: String,
    original_name: String,
    relative_path: String,
    media_type: String,
    content_mode: String,
    object_sha256: Vec<u8>,
    object_bytes: i64,
    observed_at_ms: i64,
    recorded_at_ms: i64,
    grants_capability: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

type CurationEventGroup = Vec<(String, i64, CurationEventPayload)>;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TopicObservationRecord {
    observation_id: EventId,
    settlement_event_id: EventId,
    proposal_ordinal: u32,
    topic_id: MemoryTopicId,
    lease_id: CurationLeaseId,
    conversation_id: ConversationId,
    relation: CurationRelation,
    normalized_content_sha256: Sha256Digest,
    proposal: CurationProposal,
    sources: Vec<RecordSource>,
    observed_at_ms: i64,
    integrity_sha256: Sha256Digest,
}

struct AppliedTopic {
    topic: MemoryTopic,
    proposal: CurationProposal,
    sources: Vec<RecordSource>,
    normalized_content_sha256: Sha256Digest,
}

struct HotTopicCandidate {
    topic: MemoryTopic,
    memory: MemoryRecord,
    scope_distance: u8,
}

struct CuratedProposalContext {
    proposal: CurationProposal,
    scope: ContextScope,
    applicability: ClaimApplicability,
    sources: Vec<RecordSource>,
    explicit_owner: bool,
    topic_identity_sha256: Sha256Digest,
    normalized_content_sha256: Sha256Digest,
}

struct StoredTopicProjection {
    topic_identity_sha256: Vec<u8>,
    topic_key: String,
    scope_kind: String,
    current_memory_id: String,
    current_memory_version: i64,
    current_memory_sha256: Vec<u8>,
    pending_memory_id: Option<String>,
    pending_memory_version: Option<i64>,
    pending_memory_sha256: Option<Vec<u8>>,
    recurrence_count: i64,
    independent_conversation_count: i64,
    explicit_owner: i64,
    lifecycle: String,
    created_at_ms: i64,
    last_reinforced_at_ms: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

struct CuratedSourceObservation {
    temporary: i64,
    contribution_enabled: i64,
    owner_id: String,
    profile_id: Option<String>,
    project_id: Option<String>,
    conversation_id: String,
    branch_id: String,
    disposition_kind: String,
    integrity_sha256: Vec<u8>,
}

struct StoredTopicObservationProjection {
    observation_id: String,
    proposal_ordinal: i64,
    topic_id: String,
    lease_id: String,
    conversation_id: String,
    relation: String,
    normalized_content_sha256: Vec<u8>,
    observed_at_ms: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TopicReviewEventRecord {
    review: MemoryTopicReview,
    before: MemoryTopic,
    after: MemoryTopic,
    integrity_sha256: Sha256Digest,
}

struct StoredTopicReviewEventProjection {
    event_id: String,
    topic_id: String,
    owner_id: String,
    decision: String,
    occurred_at_ms: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CompactionEventPayload {
    revision: CompactionRevisionRef,
    source_set_sha256: Sha256Digest,
}

struct StoredCompactionProjection {
    version: i64,
    previous_compaction_id: Option<String>,
    owner_id: String,
    profile_id: Option<String>,
    project_id: Option<String>,
    conversation_id: String,
    branch_id: String,
    through_seq: i64,
    block_count: i64,
    source_message_count: i64,
    source_set_sha256: Vec<u8>,
    created_at_ms: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkingContextArtifactEventPayload {
    artifact_id: WorkingContextArtifactId,
    integrity_sha256: Sha256Digest,
    prior_status: Option<WorkingContextArtifactStatus>,
    status: WorkingContextArtifactStatus,
}

struct StoredWorkingContextProjection {
    owner_id: String,
    profile_id: Option<String>,
    project_id: Option<String>,
    conversation_id: Option<String>,
    task_id: Option<String>,
    branch_id: Option<String>,
    workspace_revision: Option<String>,
    kind: String,
    source_set_sha256: Vec<u8>,
    content_sha256: Vec<u8>,
    compressed_sha256: Vec<u8>,
    original_utf8_bytes: i64,
    compressed_bytes: i64,
    created_at_ms: i64,
    expires_at_ms: Option<i64>,
    record_json: String,
    integrity_sha256: Vec<u8>,
    status: String,
    status_updated_at_ms: i64,
}

const MIGRATION_1: &str = r"
CREATE TABLE schema_migrations(
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL CHECK(applied_at_ms >= 0)
) STRICT;

CREATE TABLE memory_controls(
    control_key TEXT PRIMARY KEY CHECK(length(control_key) = 64),
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    version INTEGER NOT NULL CHECK(version > 0),
    recall_enabled INTEGER NOT NULL CHECK(recall_enabled IN (0, 1)),
    proposals_enabled INTEGER NOT NULL CHECK(proposals_enabled IN (0, 1)),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE memory_control_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    control_key TEXT NOT NULL REFERENCES memory_controls(control_key),
    version INTEGER NOT NULL CHECK(version > 0),
    event_kind TEXT NOT NULL CHECK(event_kind IN ('created', 'updated')),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json))
) STRICT;

CREATE TABLE conversations(
    conversation_id TEXT PRIMARY KEY,
    initial_branch_id TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    project_id TEXT,
    temporary INTEGER NOT NULL CHECK(temporary IN (0, 1)),
    contribution_enabled INTEGER NOT NULL CHECK(contribution_enabled IN (0, 1)),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE branches(
    branch_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    parent_branch_id TEXT REFERENCES branches(branch_id),
    forked_from_message_id TEXT,
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;
CREATE INDEX branches_by_conversation ON branches(conversation_id, created_at_ms);

CREATE TABLE messages(
    seq INTEGER PRIMARY KEY,
    message_id TEXT NOT NULL UNIQUE,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    branch_id TEXT NOT NULL REFERENCES branches(branch_id),
    role TEXT NOT NULL CHECK(role IN ('owner', 'assistant', 'tool', 'controller')),
    content TEXT NOT NULL CHECK(length(content) BETWEEN 1 AND 1048576),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    parent_message_id TEXT REFERENCES messages(message_id),
    retry_of_message_id TEXT REFERENCES messages(message_id),
    edit_of_message_id TEXT REFERENCES messages(message_id),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX messages_by_branch_seq ON messages(conversation_id, branch_id, seq);

CREATE TABLE external_context_exposures(
    exposure_seq INTEGER PRIMARY KEY,
    exposure_id TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    branch_id TEXT NOT NULL REFERENCES branches(branch_id),
    context_kind TEXT NOT NULL CHECK(context_kind IN (
        'web', 'mcp', 'browser', 'attachment', 'imported_document'
    )),
    source_id TEXT NOT NULL CHECK(length(source_id) BETWEEN 1 AND 4096),
    source_sha256 BLOB NOT NULL CHECK(length(source_sha256) = 32),
    observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0),
    recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms >= observed_at_ms),
    prior_curation_event_seq INTEGER NOT NULL CHECK(prior_curation_event_seq >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX external_context_exposures_by_conversation
    ON external_context_exposures(conversation_id, exposure_seq);

CREATE TABLE curation_states(
    conversation_id TEXT PRIMARY KEY REFERENCES conversations(conversation_id),
    watermark_seq INTEGER NOT NULL CHECK(watermark_seq >= 0),
    latest_seq INTEGER NOT NULL CHECK(latest_seq >= watermark_seq),
    last_activity_at_ms INTEGER NOT NULL CHECK(last_activity_at_ms >= 0),
    lease_id TEXT UNIQUE,
    lease_claimed_at_ms INTEGER,
    lease_expires_at_ms INTEGER,
    lease_through_seq INTEGER,
    CHECK(
        (lease_id IS NULL AND lease_claimed_at_ms IS NULL
         AND lease_expires_at_ms IS NULL AND lease_through_seq IS NULL)
        OR
        (lease_id IS NOT NULL AND lease_claimed_at_ms >= 0
         AND lease_expires_at_ms > lease_claimed_at_ms
         AND lease_through_seq > watermark_seq
         AND lease_through_seq <= latest_seq)
    )
) STRICT, WITHOUT ROWID;
CREATE INDEX curation_states_by_eligibility
    ON curation_states(last_activity_at_ms, conversation_id);

CREATE TABLE curation_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    lease_id TEXT NOT NULL,
    event_kind TEXT NOT NULL CHECK(event_kind IN ('claimed', 'released', 'settled', 'expired')),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json))
) STRICT;

CREATE TABLE time_contexts(
    message_id TEXT PRIMARY KEY REFERENCES messages(message_id),
    observed_utc_ms INTEGER NOT NULL CHECK(observed_utc_ms >= 0),
    owner_local_civil TEXT NOT NULL CHECK(length(owner_local_civil) BETWEEN 1 AND 128),
    owner_iana_zone TEXT NOT NULL CHECK(length(owner_iana_zone) BETWEEN 1 AND 255),
    owner_utc_offset_seconds INTEGER NOT NULL
        CHECK(owner_utc_offset_seconds BETWEEN -86400 AND 86400),
    session_started_at_ms INTEGER NOT NULL CHECK(session_started_at_ms >= 0),
    previous_owner_interaction_at_ms INTEGER
        CHECK(previous_owner_interaction_at_ms IS NULL OR previous_owner_interaction_at_ms >= 0),
    previous_owner_gap TEXT CHECK(previous_owner_gap IS NULL OR length(previous_owner_gap) <= 128),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE inbox(
    inbox_entry_id TEXT PRIMARY KEY,
    source_message_id TEXT NOT NULL UNIQUE REFERENCES messages(message_id),
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    branch_id TEXT NOT NULL REFERENCES branches(branch_id),
    enqueued_at_ms INTEGER NOT NULL CHECK(enqueued_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE dispositions(
    disposition_id TEXT PRIMARY KEY,
    inbox_entry_id TEXT NOT NULL UNIQUE REFERENCES inbox(inbox_entry_id),
    kind TEXT NOT NULL CHECK(kind IN (
        'answer_only', 'amend_active', 'replace_active', 'retain_later', 'control'
    )),
    goal_id TEXT,
    plan_id TEXT,
    plan_revision INTEGER CHECK(plan_revision IS NULL OR plan_revision > 0),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    CHECK(kind != 'answer_only' OR (
        goal_id IS NULL AND plan_id IS NULL AND plan_revision IS NULL
    ))
) STRICT, WITHOUT ROWID;

CREATE TABLE memory_versions(
    memory_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    project_id TEXT,
    conversation_id TEXT,
    task_id TEXT,
    branch_id TEXT,
    workspace_revision TEXT,
    scope_kind TEXT NOT NULL CHECK(scope_kind IN (
        'conversation', 'task', 'project', 'profile', 'owner_global'
    )),
    kind TEXT NOT NULL CHECK(kind IN (
        'preference', 'fact', 'decision', 'constraint', 'procedure', 'hypothesis'
    )),
    authority TEXT NOT NULL CHECK(authority IN (
        'owner_explicit', 'owner_correction', 'controller_observed',
        'model_proposal', 'external_untrusted'
    )),
    content TEXT NOT NULL CHECK(length(content) BETWEEN 1 AND 1048576),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0),
    valid_from_ms INTEGER,
    valid_until_ms INTEGER,
    expires_at_ms INTEGER,
    delete_with_sources INTEGER NOT NULL CHECK(delete_with_sources IN (0, 1)),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(memory_id, version)
) STRICT, WITHOUT ROWID;
CREATE INDEX memory_versions_by_applicability
    ON memory_versions(owner_id, task_id, branch_id, workspace_revision);

CREATE TABLE memory_heads(
    memory_id TEXT PRIMARY KEY,
    current_version INTEGER NOT NULL CHECK(current_version > 0),
    admission TEXT NOT NULL CHECK(admission IN ('candidate', 'recallable')),
    verification TEXT NOT NULL CHECK(verification IN (
        'hypothesis', 'unverified', 'verified', 'owner_approved', 'disputed'
    )),
    lifecycle TEXT NOT NULL CHECK(lifecycle IN (
        'current', 'superseded', 'rejected', 'expired', 'deleted'
    )),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    FOREIGN KEY(memory_id, current_version)
        REFERENCES memory_versions(memory_id, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE memory_sources(
    memory_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_sha256 BLOB NOT NULL CHECK(length(source_sha256) = 32),
    provenance TEXT NOT NULL,
    PRIMARY KEY(memory_id, version, ordinal),
    FOREIGN KEY(memory_id, version) REFERENCES memory_versions(memory_id, version)
) STRICT, WITHOUT ROWID;
CREATE INDEX memory_sources_by_source ON memory_sources(source_type, source_id);

CREATE TABLE memory_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    memory_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    event_kind TEXT NOT NULL,
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
    FOREIGN KEY(memory_id, version) REFERENCES memory_versions(memory_id, version)
) STRICT;
CREATE INDEX memory_events_by_record ON memory_events(memory_id, event_seq);

CREATE VIRTUAL TABLE memory_fts USING fts5(
    stable_id UNINDEXED, version UNINDEXED, content,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE memory_topics(
    topic_id TEXT PRIMARY KEY,
    topic_identity_sha256 BLOB NOT NULL UNIQUE CHECK(length(topic_identity_sha256) = 32),
    topic_key TEXT NOT NULL CHECK(length(topic_key) BETWEEN 1 AND 128),
    scope_kind TEXT NOT NULL CHECK(scope_kind IN (
        'conversation', 'project', 'profile'
    )),
    current_memory_id TEXT NOT NULL,
    current_memory_version INTEGER NOT NULL CHECK(current_memory_version > 0),
    current_memory_sha256 BLOB NOT NULL CHECK(length(current_memory_sha256) = 32),
    pending_memory_id TEXT,
    pending_memory_version INTEGER,
    pending_memory_sha256 BLOB,
    recurrence_count INTEGER NOT NULL CHECK(recurrence_count > 0),
    independent_conversation_count INTEGER NOT NULL
        CHECK(independent_conversation_count > 0),
    explicit_owner INTEGER NOT NULL CHECK(explicit_owner IN (0, 1)),
    lifecycle TEXT NOT NULL CHECK(lifecycle IN (
        'current', 'superseded', 'rejected', 'expired', 'deleted'
    )),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    last_reinforced_at_ms INTEGER NOT NULL CHECK(last_reinforced_at_ms >= created_at_ms),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(current_memory_id, current_memory_version)
        REFERENCES memory_versions(memory_id, version),
    FOREIGN KEY(pending_memory_id, pending_memory_version)
        REFERENCES memory_versions(memory_id, version),
    CHECK(
        (pending_memory_id IS NULL AND pending_memory_version IS NULL
         AND pending_memory_sha256 IS NULL)
        OR
        (pending_memory_id IS NOT NULL AND pending_memory_version > 0
         AND length(pending_memory_sha256) = 32)
    )
) STRICT, WITHOUT ROWID;

CREATE TABLE topic_observations(
    observation_seq INTEGER PRIMARY KEY,
    observation_id TEXT NOT NULL UNIQUE,
    settlement_event_id TEXT NOT NULL REFERENCES curation_events(event_id),
    proposal_ordinal INTEGER NOT NULL CHECK(proposal_ordinal >= 0),
    topic_id TEXT NOT NULL REFERENCES memory_topics(topic_id),
    lease_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    relation TEXT NOT NULL CHECK(relation IN ('new', 'reinforce', 'update', 'dispute')),
    normalized_content_sha256 BLOB NOT NULL CHECK(length(normalized_content_sha256) = 32),
    observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(settlement_event_id, proposal_ordinal),
    UNIQUE(lease_id, proposal_ordinal)
) STRICT;
CREATE INDEX topic_observations_by_topic
    ON topic_observations(topic_id, observation_seq);

CREATE TABLE topic_review_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    topic_id TEXT NOT NULL REFERENCES memory_topics(topic_id),
    owner_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('accept_pending', 'retain_current')),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX topic_review_events_by_topic
    ON topic_review_events(topic_id, event_seq);

CREATE TABLE knowledge_versions(
    knowledge_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    project_id TEXT,
    conversation_id TEXT,
    task_id TEXT,
    branch_id TEXT,
    workspace_revision TEXT,
    kind TEXT NOT NULL CHECK(kind IN (
        'preference', 'fact', 'decision', 'constraint', 'procedure', 'hypothesis'
    )),
    content TEXT NOT NULL CHECK(length(content) BETWEEN 1 AND 1048576),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0),
    valid_from_ms INTEGER,
    valid_until_ms INTEGER,
    expires_at_ms INTEGER,
    delete_with_sources INTEGER NOT NULL CHECK(delete_with_sources IN (0, 1)),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(knowledge_id, version)
) STRICT, WITHOUT ROWID;
CREATE INDEX knowledge_versions_by_applicability
    ON knowledge_versions(owner_id, task_id, branch_id, workspace_revision);

CREATE TABLE knowledge_heads(
    knowledge_id TEXT PRIMARY KEY,
    current_version INTEGER NOT NULL CHECK(current_version > 0),
    admission TEXT NOT NULL CHECK(admission IN ('candidate', 'recallable')),
    verification TEXT NOT NULL CHECK(verification IN (
        'hypothesis', 'unverified', 'verified', 'owner_approved', 'disputed'
    )),
    lifecycle TEXT NOT NULL CHECK(lifecycle IN (
        'current', 'superseded', 'rejected', 'expired', 'deleted'
    )),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    FOREIGN KEY(knowledge_id, current_version)
        REFERENCES knowledge_versions(knowledge_id, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE knowledge_sources(
    knowledge_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_sha256 BLOB NOT NULL CHECK(length(source_sha256) = 32),
    provenance TEXT NOT NULL,
    PRIMARY KEY(knowledge_id, version, ordinal),
    FOREIGN KEY(knowledge_id, version)
        REFERENCES knowledge_versions(knowledge_id, version)
) STRICT, WITHOUT ROWID;
CREATE INDEX knowledge_sources_by_source ON knowledge_sources(source_type, source_id);

CREATE TABLE knowledge_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    knowledge_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    event_kind TEXT NOT NULL,
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
    FOREIGN KEY(knowledge_id, version)
        REFERENCES knowledge_versions(knowledge_id, version)
) STRICT;
CREATE INDEX knowledge_events_by_record ON knowledge_events(knowledge_id, event_seq);

CREATE VIRTUAL TABLE knowledge_fts USING fts5(
    stable_id UNINDEXED, version UNINDEXED, content,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE source_deletion_tombstones(
    operation_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_sha256 BLOB NOT NULL CHECK(length(source_sha256) = 32),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    memory_rewritten INTEGER NOT NULL CHECK(memory_rewritten >= 0),
    memory_deleted INTEGER NOT NULL CHECK(memory_deleted >= 0),
    knowledge_rewritten INTEGER NOT NULL CHECK(knowledge_rewritten >= 0),
    knowledge_deleted INTEGER NOT NULL CHECK(knowledge_deleted >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(owner_id, source_type, source_id, source_sha256)
) STRICT, WITHOUT ROWID;

CREATE TABLE capsules(
    capsule_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    project_id TEXT,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    previous_capsule_id TEXT REFERENCES capsules(capsule_id),
    workspace_revision TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(task_id, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE capsule_heads(
    task_id TEXT PRIMARY KEY,
    capsule_id TEXT NOT NULL UNIQUE REFERENCES capsules(capsule_id),
    version INTEGER NOT NULL CHECK(version > 0),
    workspace_revision TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER conversations_no_update BEFORE UPDATE ON conversations
BEGIN SELECT RAISE(ABORT, 'conversations are immutable'); END;
CREATE TRIGGER conversations_no_delete BEFORE DELETE ON conversations
BEGIN SELECT RAISE(ABORT, 'conversations are immutable'); END;
CREATE TRIGGER branches_no_update BEFORE UPDATE ON branches
BEGIN SELECT RAISE(ABORT, 'branches are immutable'); END;
CREATE TRIGGER branches_no_delete BEFORE DELETE ON branches
BEGIN SELECT RAISE(ABORT, 'branches are immutable'); END;
CREATE TRIGGER messages_no_update BEFORE UPDATE ON messages
BEGIN SELECT RAISE(ABORT, 'messages are immutable'); END;
CREATE TRIGGER messages_no_delete BEFORE DELETE ON messages
BEGIN SELECT RAISE(ABORT, 'messages are immutable'); END;
CREATE TRIGGER external_context_exposures_no_update
BEFORE UPDATE ON external_context_exposures
BEGIN SELECT RAISE(ABORT, 'external context exposures are append-only'); END;
CREATE TRIGGER external_context_exposures_no_delete
BEFORE DELETE ON external_context_exposures
BEGIN SELECT RAISE(ABORT, 'external context exposures are append-only'); END;
CREATE TRIGGER time_contexts_no_update BEFORE UPDATE ON time_contexts
BEGIN SELECT RAISE(ABORT, 'time contexts are immutable'); END;
CREATE TRIGGER time_contexts_no_delete BEFORE DELETE ON time_contexts
BEGIN SELECT RAISE(ABORT, 'time contexts are immutable'); END;
CREATE TRIGGER inbox_no_update BEFORE UPDATE ON inbox
BEGIN SELECT RAISE(ABORT, 'inbox entries are immutable'); END;
CREATE TRIGGER inbox_no_delete BEFORE DELETE ON inbox
BEGIN SELECT RAISE(ABORT, 'inbox entries are immutable'); END;
CREATE TRIGGER dispositions_no_update BEFORE UPDATE ON dispositions
BEGIN SELECT RAISE(ABORT, 'dispositions are immutable'); END;
CREATE TRIGGER dispositions_no_delete BEFORE DELETE ON dispositions
BEGIN SELECT RAISE(ABORT, 'dispositions are immutable'); END;
CREATE TRIGGER memory_control_events_no_update BEFORE UPDATE ON memory_control_events
BEGIN SELECT RAISE(ABORT, 'memory control events are append-only'); END;
CREATE TRIGGER memory_control_events_no_delete BEFORE DELETE ON memory_control_events
BEGIN SELECT RAISE(ABORT, 'memory control events are append-only'); END;
CREATE TRIGGER curation_events_no_update BEFORE UPDATE ON curation_events
BEGIN SELECT RAISE(ABORT, 'curation events are append-only'); END;
CREATE TRIGGER curation_events_no_delete BEFORE DELETE ON curation_events
BEGIN SELECT RAISE(ABORT, 'curation events are append-only'); END;
CREATE TRIGGER memory_versions_no_update BEFORE UPDATE ON memory_versions
BEGIN SELECT RAISE(ABORT, 'memory versions are immutable'); END;
CREATE TRIGGER memory_versions_no_delete BEFORE DELETE ON memory_versions
BEGIN SELECT RAISE(ABORT, 'memory versions are immutable'); END;
CREATE TRIGGER memory_sources_no_update BEFORE UPDATE ON memory_sources
BEGIN SELECT RAISE(ABORT, 'memory sources are immutable'); END;
CREATE TRIGGER memory_sources_no_delete BEFORE DELETE ON memory_sources
BEGIN SELECT RAISE(ABORT, 'memory sources are immutable'); END;
CREATE TRIGGER memory_events_no_update BEFORE UPDATE ON memory_events
BEGIN SELECT RAISE(ABORT, 'memory events are append-only'); END;
CREATE TRIGGER memory_events_no_delete BEFORE DELETE ON memory_events
BEGIN SELECT RAISE(ABORT, 'memory events are append-only'); END;
CREATE TRIGGER topic_observations_no_update BEFORE UPDATE ON topic_observations
BEGIN SELECT RAISE(ABORT, 'topic observations are append-only'); END;
CREATE TRIGGER topic_observations_no_delete BEFORE DELETE ON topic_observations
BEGIN SELECT RAISE(ABORT, 'topic observations are append-only'); END;
CREATE TRIGGER topic_review_events_no_update BEFORE UPDATE ON topic_review_events
BEGIN SELECT RAISE(ABORT, 'topic review events are append-only'); END;
CREATE TRIGGER topic_review_events_no_delete BEFORE DELETE ON topic_review_events
BEGIN SELECT RAISE(ABORT, 'topic review events are append-only'); END;
CREATE TRIGGER knowledge_versions_no_update BEFORE UPDATE ON knowledge_versions
BEGIN SELECT RAISE(ABORT, 'knowledge versions are immutable'); END;
CREATE TRIGGER knowledge_versions_no_delete BEFORE DELETE ON knowledge_versions
BEGIN SELECT RAISE(ABORT, 'knowledge versions are immutable'); END;
CREATE TRIGGER knowledge_sources_no_update BEFORE UPDATE ON knowledge_sources
BEGIN SELECT RAISE(ABORT, 'knowledge sources are immutable'); END;
CREATE TRIGGER knowledge_sources_no_delete BEFORE DELETE ON knowledge_sources
BEGIN SELECT RAISE(ABORT, 'knowledge sources are immutable'); END;
CREATE TRIGGER knowledge_events_no_update BEFORE UPDATE ON knowledge_events
BEGIN SELECT RAISE(ABORT, 'knowledge events are append-only'); END;
CREATE TRIGGER knowledge_events_no_delete BEFORE DELETE ON knowledge_events
BEGIN SELECT RAISE(ABORT, 'knowledge events are append-only'); END;
CREATE TRIGGER source_deletion_tombstones_no_update
BEFORE UPDATE ON source_deletion_tombstones
BEGIN SELECT RAISE(ABORT, 'source deletion tombstones are immutable'); END;
CREATE TRIGGER source_deletion_tombstones_no_delete
BEFORE DELETE ON source_deletion_tombstones
BEGIN SELECT RAISE(ABORT, 'source deletion tombstones are immutable'); END;
CREATE TRIGGER capsules_no_update BEFORE UPDATE ON capsules
BEGIN SELECT RAISE(ABORT, 'capsules are immutable'); END;
CREATE TRIGGER capsules_no_delete BEFORE DELETE ON capsules
BEGIN SELECT RAISE(ABORT, 'capsules are immutable'); END;
";

const MIGRATION_2: &str = r"
CREATE TABLE compaction_revisions(
    compaction_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL CHECK(version > 0),
    previous_compaction_id TEXT REFERENCES compaction_revisions(compaction_id),
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    project_id TEXT,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    branch_id TEXT NOT NULL REFERENCES branches(branch_id),
    through_seq INTEGER NOT NULL CHECK(through_seq > 0),
    block_count INTEGER NOT NULL CHECK(block_count > 0),
    source_message_count INTEGER NOT NULL CHECK(source_message_count > 0),
    source_set_sha256 BLOB NOT NULL CHECK(length(source_set_sha256) = 32),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(branch_id, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE compaction_blocks(
    compaction_id TEXT NOT NULL REFERENCES compaction_revisions(compaction_id),
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    block_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK(kind IN (
        'instruction', 'goal', 'decision', 'evidence', 'open_loop', 'conversation'
    )),
    fidelity TEXT NOT NULL CHECK(fidelity IN ('exact', 'derived')),
    source_started_at_ms INTEGER NOT NULL CHECK(source_started_at_ms >= 0),
    source_ended_at_ms INTEGER NOT NULL CHECK(source_ended_at_ms >= source_started_at_ms),
    source_set_sha256 BLOB NOT NULL CHECK(length(source_set_sha256) = 32),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(compaction_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE compaction_heads(
    branch_id TEXT PRIMARY KEY REFERENCES branches(branch_id),
    compaction_id TEXT NOT NULL UNIQUE REFERENCES compaction_revisions(compaction_id),
    version INTEGER NOT NULL CHECK(version > 0),
    through_seq INTEGER NOT NULL CHECK(through_seq > 0),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE compaction_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    compaction_id TEXT NOT NULL REFERENCES compaction_revisions(compaction_id),
    branch_id TEXT NOT NULL REFERENCES branches(branch_id),
    version INTEGER NOT NULL CHECK(version > 0),
    event_kind TEXT NOT NULL CHECK(event_kind = 'published'),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json))
) STRICT;

CREATE TABLE working_context_artifacts(
    artifact_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    project_id TEXT,
    conversation_id TEXT,
    task_id TEXT,
    branch_id TEXT,
    workspace_revision TEXT,
    kind TEXT NOT NULL CHECK(kind IN (
        'conversation_archive', 'project_checkpoint',
        'task_checkpoint', 'retrieval_cache'
    )),
    source_set_sha256 BLOB NOT NULL CHECK(length(source_set_sha256) = 32),
    content_sha256 BLOB NOT NULL CHECK(length(content_sha256) = 32),
    compressed_sha256 BLOB NOT NULL CHECK(length(compressed_sha256) = 32),
    original_utf8_bytes INTEGER NOT NULL CHECK(original_utf8_bytes >= 0),
    compressed_bytes INTEGER NOT NULL CHECK(compressed_bytes > 0),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    expires_at_ms INTEGER,
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;
CREATE INDEX working_context_artifacts_by_scope
    ON working_context_artifacts(owner_id, profile_id, project_id,
                                 conversation_id, task_id, branch_id,
                                 workspace_revision);

CREATE TABLE working_context_artifact_sources(
    artifact_id TEXT NOT NULL REFERENCES working_context_artifacts(artifact_id),
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    domain TEXT NOT NULL CHECK(domain IN (
        'message', 'compaction', 'capsule', 'evidence'
    )),
    source_id TEXT NOT NULL,
    version INTEGER CHECK(version IS NULL OR version > 0),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(artifact_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE working_context_artifact_heads(
    artifact_id TEXT PRIMARY KEY REFERENCES working_context_artifacts(artifact_id),
    status TEXT NOT NULL CHECK(status IN (
        'active', 'expired', 'evicted', 'corrupt', 'deleted'
    )),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE working_context_artifact_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    artifact_id TEXT NOT NULL REFERENCES working_context_artifacts(artifact_id),
    event_kind TEXT NOT NULL CHECK(event_kind IN (
        'published', 'expired', 'evicted', 'corrupt', 'deleted'
    )),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json))
) STRICT;

CREATE TRIGGER compaction_revisions_no_update BEFORE UPDATE ON compaction_revisions
BEGIN SELECT RAISE(ABORT, 'compaction revisions are immutable'); END;
CREATE TRIGGER compaction_revisions_no_delete BEFORE DELETE ON compaction_revisions
BEGIN SELECT RAISE(ABORT, 'compaction revisions are immutable'); END;
CREATE TRIGGER compaction_blocks_no_update BEFORE UPDATE ON compaction_blocks
BEGIN SELECT RAISE(ABORT, 'compaction blocks are immutable'); END;
CREATE TRIGGER compaction_blocks_no_delete BEFORE DELETE ON compaction_blocks
BEGIN SELECT RAISE(ABORT, 'compaction blocks are immutable'); END;
CREATE TRIGGER compaction_events_no_update BEFORE UPDATE ON compaction_events
BEGIN SELECT RAISE(ABORT, 'compaction events are append-only'); END;
CREATE TRIGGER compaction_events_no_delete BEFORE DELETE ON compaction_events
BEGIN SELECT RAISE(ABORT, 'compaction events are append-only'); END;
CREATE TRIGGER compaction_heads_no_delete BEFORE DELETE ON compaction_heads
BEGIN SELECT RAISE(ABORT, 'compaction heads cannot be deleted'); END;
CREATE TRIGGER working_context_artifacts_no_update BEFORE UPDATE ON working_context_artifacts
BEGIN SELECT RAISE(ABORT, 'working-context artifacts are immutable'); END;
CREATE TRIGGER working_context_artifacts_no_delete BEFORE DELETE ON working_context_artifacts
BEGIN SELECT RAISE(ABORT, 'working-context artifacts are immutable'); END;
CREATE TRIGGER working_context_artifact_sources_no_update
BEFORE UPDATE ON working_context_artifact_sources
BEGIN SELECT RAISE(ABORT, 'working-context artifact sources are immutable'); END;
CREATE TRIGGER working_context_artifact_sources_no_delete
BEFORE DELETE ON working_context_artifact_sources
BEGIN SELECT RAISE(ABORT, 'working-context artifact sources are immutable'); END;
CREATE TRIGGER working_context_artifact_events_no_update
BEFORE UPDATE ON working_context_artifact_events
BEGIN SELECT RAISE(ABORT, 'working-context artifact events are append-only'); END;
CREATE TRIGGER working_context_artifact_events_no_delete
BEFORE DELETE ON working_context_artifact_events
BEGIN SELECT RAISE(ABORT, 'working-context artifact events are append-only'); END;
CREATE TRIGGER working_context_artifact_heads_no_delete
BEFORE DELETE ON working_context_artifact_heads
BEGIN SELECT RAISE(ABORT, 'working-context artifact heads cannot be deleted'); END;
";

const MIGRATION_3: &str = r"
CREATE TABLE retrieval_audits(
    audit_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    project_id TEXT,
    conversation_id TEXT,
    task_id TEXT,
    branch_id TEXT,
    workspace_revision TEXT,
    applicable_at_ms INTEGER NOT NULL CHECK(applicable_at_ms >= 0),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    angle_count INTEGER NOT NULL CHECK(angle_count BETWEEN 1 AND 8),
    selected_count INTEGER NOT NULL CHECK(selected_count BETWEEN 0 AND 100),
    excluded_count INTEGER NOT NULL CHECK(excluded_count >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;
CREATE INDEX retrieval_audits_by_scope_time
    ON retrieval_audits(owner_id, profile_id, project_id,
                        conversation_id, occurred_at_ms, audit_id);
CREATE TRIGGER retrieval_audits_no_update BEFORE UPDATE ON retrieval_audits
BEGIN SELECT RAISE(ABORT, 'retrieval audits are immutable'); END;
CREATE TRIGGER retrieval_audits_no_delete BEFORE DELETE ON retrieval_audits
BEGIN SELECT RAISE(ABORT, 'retrieval audits are immutable'); END;
";

const MIGRATION_4: &str = r"
CREATE TABLE memory_storage_quotas(
    owner_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL CHECK(version > 0),
    limit_bytes INTEGER NOT NULL
        CHECK(limit_bytes BETWEEN 1073741824 AND 1649267441664),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE memory_storage_quota_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL REFERENCES memory_storage_quotas(owner_id),
    version INTEGER NOT NULL CHECK(version > 0),
    event_kind TEXT NOT NULL CHECK(event_kind IN ('created', 'updated')),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json))
) STRICT;
CREATE INDEX memory_storage_quota_events_by_owner
    ON memory_storage_quota_events(owner_id, event_seq);

CREATE TRIGGER memory_storage_quotas_no_delete
BEFORE DELETE ON memory_storage_quotas
BEGIN SELECT RAISE(ABORT, 'memory storage quotas cannot be deleted'); END;
CREATE TRIGGER memory_storage_quota_events_no_update
BEFORE UPDATE ON memory_storage_quota_events
BEGIN SELECT RAISE(ABORT, 'memory storage quota events are append-only'); END;
CREATE TRIGGER memory_storage_quota_events_no_delete
BEFORE DELETE ON memory_storage_quota_events
BEGIN SELECT RAISE(ABORT, 'memory storage quota events are append-only'); END;
";

const MIGRATION_5: &str = r"
CREATE TABLE conversation_deletion_tombstones(
    operation_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    deleted_conversation_sha256 BLOB NOT NULL
        CHECK(length(deleted_conversation_sha256) = 32),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    purged_source_set_sha256 BLOB NOT NULL
        CHECK(length(purged_source_set_sha256) = 32),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(owner_id, conversation_id)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER conversation_deletion_tombstones_no_update
BEFORE UPDATE ON conversation_deletion_tombstones
BEGIN SELECT RAISE(ABORT, 'conversation deletion tombstones are immutable'); END;
CREATE TRIGGER conversation_deletion_tombstones_no_delete
BEFORE DELETE ON conversation_deletion_tombstones
BEGIN SELECT RAISE(ABORT, 'conversation deletion tombstones are immutable'); END;
";

const MIGRATION_6: &str = r"
CREATE TABLE memory_fts_rows(
    fts_rowid INTEGER PRIMARY KEY CHECK(fts_rowid > 0),
    stable_id TEXT NOT NULL UNIQUE REFERENCES memory_heads(memory_id)
) STRICT;

CREATE TABLE knowledge_fts_rows(
    fts_rowid INTEGER PRIMARY KEY CHECK(fts_rowid > 0),
    stable_id TEXT NOT NULL UNIQUE REFERENCES knowledge_heads(knowledge_id)
) STRICT;

INSERT INTO memory_fts_rows(fts_rowid, stable_id)
SELECT rowid, stable_id FROM memory_fts ORDER BY rowid;

INSERT INTO knowledge_fts_rows(fts_rowid, stable_id)
SELECT rowid, stable_id FROM knowledge_fts ORDER BY rowid;
";

const MIGRATION_7: &str = r"
DELETE FROM memory_fts_rows;
DELETE FROM knowledge_fts_rows;

DROP TABLE memory_fts;
DROP TABLE knowledge_fts;

CREATE VIRTUAL TABLE memory_fts USING fts5(
    stable_id UNINDEXED, version UNINDEXED, scope_partition, content,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE VIRTUAL TABLE knowledge_fts USING fts5(
    stable_id UNINDEXED, version UNINDEXED, scope_partition, content,
    tokenize='unicode61 remove_diacritics 2'
);
";

const MIGRATION_8: &str = r"
CREATE TABLE durable_goals(
    goal_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    profile_id TEXT,
    project_id TEXT,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    task_id TEXT NOT NULL,
    source_message_id TEXT NOT NULL REFERENCES messages(message_id),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE plan_revisions(
    plan_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision > 0),
    goal_id TEXT NOT NULL REFERENCES durable_goals(goal_id),
    previous_revision INTEGER,
    previous_integrity_sha256 BLOB,
    source_disposition_id TEXT NOT NULL UNIQUE REFERENCES dispositions(disposition_id),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(plan_id, revision),
    CHECK(
        (revision = 1 AND previous_revision IS NULL AND previous_integrity_sha256 IS NULL)
        OR
        (revision > 1 AND previous_revision = revision - 1
         AND length(previous_integrity_sha256) = 32)
    )
) STRICT, WITHOUT ROWID;

CREATE TABLE plan_nodes(
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    parent_node_id TEXT,
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(plan_id, plan_revision, node_id),
    FOREIGN KEY(plan_id, plan_revision)
        REFERENCES plan_revisions(plan_id, revision),
    FOREIGN KEY(plan_id, plan_revision, parent_node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE plan_node_dependencies(
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    dependency_node_id TEXT NOT NULL,
    PRIMARY KEY(plan_id, plan_revision, node_id, dependency_node_id),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id),
    FOREIGN KEY(plan_id, plan_revision, dependency_node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id),
    CHECK(node_id != dependency_node_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE plan_heads(
    plan_id TEXT PRIMARY KEY,
    goal_id TEXT NOT NULL UNIQUE REFERENCES durable_goals(goal_id),
    revision INTEGER NOT NULL CHECK(revision > 0),
    revision_integrity_sha256 BLOB NOT NULL
        CHECK(length(revision_integrity_sha256) = 32),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, revision) REFERENCES plan_revisions(plan_id, revision)
) STRICT, WITHOUT ROWID;

CREATE TABLE active_goal_heads(
    task_id TEXT PRIMARY KEY,
    goal_id TEXT NOT NULL UNIQUE REFERENCES durable_goals(goal_id),
    plan_id TEXT NOT NULL UNIQUE REFERENCES plan_heads(plan_id),
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    plan_integrity_sha256 BLOB NOT NULL CHECK(length(plan_integrity_sha256) = 32),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, plan_revision)
        REFERENCES plan_revisions(plan_id, revision)
) STRICT, WITHOUT ROWID;

CREATE TABLE plan_revision_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    plan_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    event_kind TEXT NOT NULL CHECK(event_kind IN ('created', 'amended', 'replaced')),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
    FOREIGN KEY(plan_id, revision) REFERENCES plan_revisions(plan_id, revision)
) STRICT;

CREATE TRIGGER durable_goals_no_update BEFORE UPDATE ON durable_goals
BEGIN SELECT RAISE(ABORT, 'durable goals are immutable'); END;
CREATE TRIGGER durable_goals_no_delete BEFORE DELETE ON durable_goals
BEGIN SELECT RAISE(ABORT, 'durable goals are immutable'); END;
CREATE TRIGGER plan_revisions_no_update BEFORE UPDATE ON plan_revisions
BEGIN SELECT RAISE(ABORT, 'plan revisions are immutable'); END;
CREATE TRIGGER plan_revisions_no_delete BEFORE DELETE ON plan_revisions
BEGIN SELECT RAISE(ABORT, 'plan revisions are immutable'); END;
CREATE TRIGGER plan_nodes_no_update BEFORE UPDATE ON plan_nodes
BEGIN SELECT RAISE(ABORT, 'plan nodes are immutable'); END;
CREATE TRIGGER plan_nodes_no_delete BEFORE DELETE ON plan_nodes
BEGIN SELECT RAISE(ABORT, 'plan nodes are immutable'); END;
CREATE TRIGGER plan_node_dependencies_no_update BEFORE UPDATE ON plan_node_dependencies
BEGIN SELECT RAISE(ABORT, 'plan dependencies are immutable'); END;
CREATE TRIGGER plan_node_dependencies_no_delete BEFORE DELETE ON plan_node_dependencies
BEGIN SELECT RAISE(ABORT, 'plan dependencies are immutable'); END;
CREATE TRIGGER plan_heads_no_delete BEFORE DELETE ON plan_heads
BEGIN SELECT RAISE(ABORT, 'plan heads cannot be deleted'); END;
CREATE TRIGGER plan_heads_revision_step BEFORE UPDATE ON plan_heads
WHEN NEW.revision != OLD.revision + 1
BEGIN SELECT RAISE(ABORT, 'plan heads advance one revision'); END;
CREATE TRIGGER active_goal_heads_no_delete BEFORE DELETE ON active_goal_heads
BEGIN SELECT RAISE(ABORT, 'active goal heads cannot be deleted'); END;
CREATE TRIGGER plan_revision_events_no_update BEFORE UPDATE ON plan_revision_events
BEGIN SELECT RAISE(ABORT, 'plan revision events are append-only'); END;
CREATE TRIGGER plan_revision_events_no_delete BEFORE DELETE ON plan_revision_events
BEGIN SELECT RAISE(ABORT, 'plan revision events are append-only'); END;
";

const MIGRATION_9: &str = r"
CREATE TABLE plan_node_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    prior_status TEXT,
    status TEXT NOT NULL CHECK(status IN (
        'pending', 'ready', 'in_progress', 'blocked', 'verifying',
        'completed', 'failed', 'cancelled', 'superseded'
    )),
    attempt_count INTEGER NOT NULL CHECK(attempt_count >= 0),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    workspace_revision TEXT,
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id)
) STRICT;
CREATE INDEX plan_node_events_by_node
    ON plan_node_events(plan_id, plan_revision, node_id, event_seq);

CREATE TABLE plan_node_heads(
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'pending', 'ready', 'in_progress', 'blocked', 'verifying',
        'completed', 'failed', 'cancelled', 'superseded'
    )),
    attempt_count INTEGER NOT NULL CHECK(attempt_count >= 0),
    last_event_id TEXT UNIQUE REFERENCES plan_node_events(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    workspace_revision TEXT,
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(plan_id, plan_revision, node_id),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER plan_node_events_no_update BEFORE UPDATE ON plan_node_events
BEGIN SELECT RAISE(ABORT, 'plan node events are append-only'); END;
CREATE TRIGGER plan_node_events_no_delete BEFORE DELETE ON plan_node_events
BEGIN SELECT RAISE(ABORT, 'plan node events are append-only'); END;
CREATE TRIGGER plan_node_heads_no_delete BEFORE DELETE ON plan_node_heads
BEGIN SELECT RAISE(ABORT, 'plan node heads cannot be deleted'); END;
";

const MIGRATION_10: &str = r"
CREATE TABLE worker_registrations(
    worker_id TEXT PRIMARY KEY,
    registered_at_ms INTEGER NOT NULL CHECK(registered_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE worker_lease_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL,
    lane TEXT NOT NULL CHECK(lane IN ('foreground', 'background')),
    lease_id TEXT NOT NULL,
    worker_id TEXT NOT NULL REFERENCES worker_registrations(worker_id),
    generation INTEGER NOT NULL CHECK(generation > 0),
    event_kind TEXT NOT NULL CHECK(event_kind IN (
        'acquired', 'renewed', 'checkpointed', 'released', 'expired', 'taken_over'
    )),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX worker_lease_events_by_task
    ON worker_lease_events(task_id, lane, event_seq);
CREATE INDEX worker_lease_events_by_lease
    ON worker_lease_events(lease_id, event_seq);

CREATE TABLE worker_lease_heads(
    task_id TEXT NOT NULL,
    lane TEXT NOT NULL CHECK(lane IN ('foreground', 'background')),
    lease_id TEXT NOT NULL UNIQUE,
    worker_id TEXT NOT NULL REFERENCES worker_registrations(worker_id),
    generation INTEGER NOT NULL CHECK(generation > 0),
    status TEXT NOT NULL CHECK(status IN ('active', 'released', 'expired')),
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    plan_integrity_sha256 BLOB NOT NULL CHECK(length(plan_integrity_sha256) = 32),
    acquired_at_ms INTEGER NOT NULL CHECK(acquired_at_ms >= 0),
    last_heartbeat_at_ms INTEGER NOT NULL CHECK(last_heartbeat_at_ms >= acquired_at_ms),
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms > last_heartbeat_at_ms),
    hard_deadline_at_ms INTEGER NOT NULL CHECK(hard_deadline_at_ms >= expires_at_ms),
    transition_count INTEGER NOT NULL CHECK(transition_count > 0),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES worker_lease_events(event_id),
    last_checkpoint_id TEXT,
    last_checkpoint_sha256 BLOB,
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(task_id, lane),
    FOREIGN KEY(plan_id, plan_revision) REFERENCES plan_revisions(plan_id, revision),
    CHECK(
        (last_checkpoint_id IS NULL AND last_checkpoint_sha256 IS NULL)
        OR
        (last_checkpoint_id IS NOT NULL AND length(last_checkpoint_sha256) = 32)
    )
) STRICT, WITHOUT ROWID;

CREATE TABLE worker_checkpoints(
    checkpoint_id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL,
    worker_id TEXT NOT NULL REFERENCES worker_registrations(worker_id),
    task_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK(generation > 0),
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    capsule_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, plan_revision) REFERENCES plan_revisions(plan_id, revision),
    FOREIGN KEY(capsule_id) REFERENCES capsules(capsule_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX worker_checkpoints_by_lease
    ON worker_checkpoints(lease_id, created_at_ms, checkpoint_id);

CREATE TABLE worker_checkpoint_heads(
    lease_id TEXT PRIMARY KEY,
    checkpoint_id TEXT NOT NULL UNIQUE REFERENCES worker_checkpoints(checkpoint_id),
    checkpoint_sha256 BLOB NOT NULL CHECK(length(checkpoint_sha256) = 32),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER worker_registrations_no_update BEFORE UPDATE ON worker_registrations
BEGIN SELECT RAISE(ABORT, 'worker registrations are immutable'); END;
CREATE TRIGGER worker_registrations_no_delete BEFORE DELETE ON worker_registrations
BEGIN SELECT RAISE(ABORT, 'worker registrations are immutable'); END;
CREATE TRIGGER worker_lease_events_no_update BEFORE UPDATE ON worker_lease_events
BEGIN SELECT RAISE(ABORT, 'worker lease events are append-only'); END;
CREATE TRIGGER worker_lease_events_no_delete BEFORE DELETE ON worker_lease_events
BEGIN SELECT RAISE(ABORT, 'worker lease events are append-only'); END;
CREATE TRIGGER worker_lease_heads_no_delete BEFORE DELETE ON worker_lease_heads
BEGIN SELECT RAISE(ABORT, 'worker lease heads cannot be deleted'); END;
CREATE TRIGGER worker_checkpoints_no_update BEFORE UPDATE ON worker_checkpoints
BEGIN SELECT RAISE(ABORT, 'worker checkpoints are immutable'); END;
CREATE TRIGGER worker_checkpoints_no_delete BEFORE DELETE ON worker_checkpoints
BEGIN SELECT RAISE(ABORT, 'worker checkpoints are immutable'); END;
CREATE TRIGGER worker_checkpoint_heads_no_delete BEFORE DELETE ON worker_checkpoint_heads
BEGIN SELECT RAISE(ABORT, 'worker checkpoint heads cannot be deleted'); END;
";

const MIGRATION_11: &str = r"
CREATE TABLE model_turn_requests(
    turn_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    lane TEXT NOT NULL CHECK(lane IN ('foreground', 'background')),
    worker_id TEXT NOT NULL REFERENCES worker_registrations(worker_id),
    lease_id TEXT NOT NULL,
    lease_generation INTEGER NOT NULL CHECK(lease_generation > 0),
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    priority TEXT NOT NULL CHECK(priority IN ('foreground', 'background')),
    queued_at_ms INTEGER NOT NULL CHECK(queued_at_ms >= 0),
    must_start_by_ms INTEGER NOT NULL CHECK(must_start_by_ms >= queued_at_ms),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, plan_revision) REFERENCES plan_revisions(plan_id, revision)
) STRICT, WITHOUT ROWID;

CREATE TABLE model_turn_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    turn_id TEXT NOT NULL REFERENCES model_turn_requests(turn_id),
    event_kind TEXT NOT NULL CHECK(event_kind IN ('queued', 'dispatched', 'settled')),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX model_turn_events_by_turn ON model_turn_events(turn_id, event_seq);

CREATE TABLE model_turn_heads(
    turn_id TEXT PRIMARY KEY REFERENCES model_turn_requests(turn_id),
    status TEXT NOT NULL CHECK(status IN (
        'queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out', 'quarantined'
    )),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES model_turn_events(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE model_permit_head(
    permit_key INTEGER PRIMARY KEY CHECK(permit_key = 1),
    generation INTEGER NOT NULL CHECK(generation > 0),
    current_turn_id TEXT UNIQUE REFERENCES model_turn_requests(turn_id),
    transition_count INTEGER NOT NULL CHECK(transition_count > 0),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES model_turn_events(event_id),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;

CREATE TABLE notification_events(
    notification_seq INTEGER PRIMARY KEY,
    notification_id TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL,
    event_kind TEXT NOT NULL CHECK(event_kind IN (
        'work_settled', 'work_failed', 'work_cancelled', 'approval_required',
        'resource_pressure', 'worker_lost', 'worker_recovered'
    )),
    severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'error', 'critical')),
    source_event_id TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX notification_events_by_owner
    ON notification_events(owner_id, notification_seq);

CREATE TABLE notification_ack_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL,
    consumer_id TEXT NOT NULL,
    prior_notification_seq INTEGER NOT NULL CHECK(prior_notification_seq >= 0),
    notification_seq INTEGER NOT NULL CHECK(notification_seq > prior_notification_seq),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX notification_ack_events_by_cursor
    ON notification_ack_events(owner_id, consumer_id, event_seq);

CREATE TABLE notification_delivery_heads(
    owner_id TEXT NOT NULL,
    consumer_id TEXT NOT NULL,
    notification_seq INTEGER NOT NULL CHECK(notification_seq >= 0),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES notification_ack_events(event_id),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(owner_id, consumer_id)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER model_turn_requests_no_update BEFORE UPDATE ON model_turn_requests
BEGIN SELECT RAISE(ABORT, 'model turn requests are immutable'); END;
CREATE TRIGGER model_turn_requests_no_delete BEFORE DELETE ON model_turn_requests
BEGIN SELECT RAISE(ABORT, 'model turn requests are immutable'); END;
CREATE TRIGGER model_turn_events_no_update BEFORE UPDATE ON model_turn_events
BEGIN SELECT RAISE(ABORT, 'model turn events are append-only'); END;
CREATE TRIGGER model_turn_events_no_delete BEFORE DELETE ON model_turn_events
BEGIN SELECT RAISE(ABORT, 'model turn events are append-only'); END;
CREATE TRIGGER model_turn_heads_no_delete BEFORE DELETE ON model_turn_heads
BEGIN SELECT RAISE(ABORT, 'model turn heads cannot be deleted'); END;
CREATE TRIGGER model_permit_head_no_delete BEFORE DELETE ON model_permit_head
BEGIN SELECT RAISE(ABORT, 'model permit head cannot be deleted'); END;
CREATE TRIGGER notification_events_no_update BEFORE UPDATE ON notification_events
BEGIN SELECT RAISE(ABORT, 'notification events are append-only'); END;
CREATE TRIGGER notification_events_no_delete BEFORE DELETE ON notification_events
BEGIN SELECT RAISE(ABORT, 'notification events are append-only'); END;
CREATE TRIGGER notification_ack_events_no_update BEFORE UPDATE ON notification_ack_events
BEGIN SELECT RAISE(ABORT, 'notification acknowledgements are append-only'); END;
CREATE TRIGGER notification_ack_events_no_delete BEFORE DELETE ON notification_ack_events
BEGIN SELECT RAISE(ABORT, 'notification acknowledgements are append-only'); END;
CREATE TRIGGER notification_delivery_heads_no_delete BEFORE DELETE ON notification_delivery_heads
BEGIN SELECT RAISE(ABORT, 'notification delivery heads cannot be deleted'); END;
";

const MIGRATION_12: &str = r"
CREATE TABLE action_attempts(
    attempt_id TEXT PRIMARY KEY,
    controller_action_id TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL,
    lane TEXT NOT NULL CHECK(lane IN ('foreground', 'background')),
    worker_id TEXT NOT NULL REFERENCES worker_registrations(worker_id),
    lease_id TEXT NOT NULL,
    lease_generation INTEGER NOT NULL CHECK(lease_generation > 0),
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    node_id TEXT NOT NULL,
    node_attempt_count INTEGER NOT NULL CHECK(node_attempt_count > 0),
    tool_name TEXT NOT NULL,
    catalog_revision INTEGER NOT NULL CHECK(catalog_revision > 0),
    prepared_at_ms INTEGER NOT NULL CHECK(prepared_at_ms >= 0),
    hard_deadline_at_ms INTEGER NOT NULL CHECK(hard_deadline_at_ms >= prepared_at_ms),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(plan_id, plan_revision, node_id, node_attempt_count),
    FOREIGN KEY(plan_id, plan_revision) REFERENCES plan_revisions(plan_id, revision),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE action_attempt_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    attempt_id TEXT NOT NULL REFERENCES action_attempts(attempt_id),
    state TEXT NOT NULL CHECK(state IN (
        'prepared', 'launched', 'observed', 'verified', 'settled',
        'failed', 'cancelled', 'timed_out', 'quarantined'
    )),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX action_attempt_events_by_attempt
    ON action_attempt_events(attempt_id, event_seq);

CREATE TABLE action_attempt_heads(
    attempt_id TEXT PRIMARY KEY REFERENCES action_attempts(attempt_id),
    state TEXT NOT NULL CHECK(state IN (
        'prepared', 'launched', 'observed', 'verified', 'settled',
        'failed', 'cancelled', 'timed_out', 'quarantined'
    )),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES action_attempt_events(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER action_attempts_no_update BEFORE UPDATE ON action_attempts
BEGIN SELECT RAISE(ABORT, 'action attempts are immutable'); END;
CREATE TRIGGER action_attempts_no_delete BEFORE DELETE ON action_attempts
BEGIN SELECT RAISE(ABORT, 'action attempts are immutable'); END;
CREATE TRIGGER action_attempt_events_no_update BEFORE UPDATE ON action_attempt_events
BEGIN SELECT RAISE(ABORT, 'action attempt events are append-only'); END;
CREATE TRIGGER action_attempt_events_no_delete BEFORE DELETE ON action_attempt_events
BEGIN SELECT RAISE(ABORT, 'action attempt events are append-only'); END;
CREATE TRIGGER action_attempt_heads_no_delete BEFORE DELETE ON action_attempt_heads
BEGIN SELECT RAISE(ABORT, 'action attempt heads cannot be deleted'); END;
";

const MIGRATION_13: &str = r"
CREATE TABLE completion_candidates(
    candidate_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    goal_id TEXT NOT NULL REFERENCES durable_goals(goal_id),
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    node_id TEXT NOT NULL,
    node_attempt_count INTEGER NOT NULL CHECK(node_attempt_count > 0),
    workspace_revision TEXT NOT NULL,
    candidate_revision_sha256 BLOB NOT NULL CHECK(length(candidate_revision_sha256) = 32),
    repair_problem_id TEXT REFERENCES repair_problems(problem_id),
    repair_attempt_id TEXT,
    frozen_at_ms INTEGER NOT NULL CHECK(frozen_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(plan_id, plan_revision, node_id, node_attempt_count, candidate_revision_sha256),
    FOREIGN KEY(plan_id, plan_revision) REFERENCES plan_revisions(plan_id, revision),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id),
    CHECK((repair_problem_id IS NULL) = (repair_attempt_id IS NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE completion_audit_requests(
    audit_id TEXT PRIMARY KEY,
    candidate_id TEXT NOT NULL UNIQUE REFERENCES completion_candidates(candidate_id),
    model_turn_id TEXT NOT NULL UNIQUE REFERENCES model_turn_requests(turn_id),
    requested_at_ms INTEGER NOT NULL CHECK(requested_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE repair_problems(
    problem_id TEXT PRIMARY KEY,
    goal_id TEXT NOT NULL REFERENCES durable_goals(goal_id),
    normalized_lineage_sha256 BLOB NOT NULL CHECK(length(normalized_lineage_sha256) = 32),
    kind TEXT NOT NULL CHECK(kind IN (
        'bug', 'syntax', 'type_mismatch', 'api_mismatch', 'missing_function',
        'disconnected_function', 'incomplete_requirement', 'unsupported_claim',
        'integration_gap', 'untested_edge'
    )),
    opened_at_ms INTEGER NOT NULL CHECK(opened_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(goal_id, normalized_lineage_sha256)
) STRICT, WITHOUT ROWID;

CREATE TABLE repair_attempts(
    attempt_id TEXT PRIMARY KEY,
    problem_id TEXT NOT NULL REFERENCES repair_problems(problem_id),
    candidate_id TEXT NOT NULL UNIQUE REFERENCES completion_candidates(candidate_id),
    ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 1 AND 3),
    started_at_ms INTEGER NOT NULL CHECK(started_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(problem_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE repair_problem_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    problem_id TEXT NOT NULL REFERENCES repair_problems(problem_id),
    event_kind TEXT NOT NULL CHECK(event_kind IN (
        'observed', 'attempt_started', 'attempt_failed', 'resolved', 'aborted', 'exhausted'
    )),
    state TEXT NOT NULL CHECK(state IN ('open', 'resolved', 'aborted', 'exhausted')),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    failed_repairs INTEGER NOT NULL CHECK(failed_repairs BETWEEN 0 AND 3),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;
CREATE INDEX repair_problem_events_by_problem
    ON repair_problem_events(problem_id, event_seq);

CREATE TABLE repair_problem_heads(
    problem_id TEXT PRIMARY KEY REFERENCES repair_problems(problem_id),
    state TEXT NOT NULL CHECK(state IN ('open', 'resolved', 'aborted', 'exhausted')),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    failed_repairs INTEGER NOT NULL CHECK(failed_repairs BETWEEN 0 AND 3),
    current_attempt_id TEXT REFERENCES repair_attempts(attempt_id),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES repair_problem_events(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE completion_audit_results(
    audit_id TEXT PRIMARY KEY REFERENCES completion_audit_requests(audit_id),
    candidate_id TEXT NOT NULL UNIQUE REFERENCES completion_candidates(candidate_id),
    disposition TEXT NOT NULL CHECK(disposition IN (
        'no_issue_found', 'repair_required', 'abort'
    )),
    repair_problem_id TEXT REFERENCES repair_problems(problem_id),
    settled_at_ms INTEGER NOT NULL CHECK(settled_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    CHECK((disposition = 'repair_required') = (repair_problem_id IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE completion_verifications(
    verification_id TEXT PRIMARY KEY,
    candidate_id TEXT NOT NULL UNIQUE REFERENCES completion_candidates(candidate_id),
    audit_id TEXT NOT NULL UNIQUE REFERENCES completion_audit_results(audit_id),
    passed INTEGER NOT NULL CHECK(passed IN (0, 1)),
    repair_problem_id TEXT REFERENCES repair_problems(problem_id),
    verified_at_ms INTEGER NOT NULL CHECK(verified_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    CHECK((passed = 0) = (repair_problem_id IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER completion_candidates_no_update BEFORE UPDATE ON completion_candidates
BEGIN SELECT RAISE(ABORT, 'completion candidates are immutable'); END;
CREATE TRIGGER completion_candidates_no_delete BEFORE DELETE ON completion_candidates
BEGIN SELECT RAISE(ABORT, 'completion candidates are immutable'); END;
CREATE TRIGGER completion_audit_requests_no_update BEFORE UPDATE ON completion_audit_requests
BEGIN SELECT RAISE(ABORT, 'completion audit requests are immutable'); END;
CREATE TRIGGER completion_audit_requests_no_delete BEFORE DELETE ON completion_audit_requests
BEGIN SELECT RAISE(ABORT, 'completion audit requests are immutable'); END;
CREATE TRIGGER completion_audit_results_no_update BEFORE UPDATE ON completion_audit_results
BEGIN SELECT RAISE(ABORT, 'completion audit results are immutable'); END;
CREATE TRIGGER completion_audit_results_no_delete BEFORE DELETE ON completion_audit_results
BEGIN SELECT RAISE(ABORT, 'completion audit results are immutable'); END;
CREATE TRIGGER repair_problems_no_update BEFORE UPDATE ON repair_problems
BEGIN SELECT RAISE(ABORT, 'repair problems are immutable'); END;
CREATE TRIGGER repair_problems_no_delete BEFORE DELETE ON repair_problems
BEGIN SELECT RAISE(ABORT, 'repair problems are immutable'); END;
CREATE TRIGGER repair_attempts_no_update BEFORE UPDATE ON repair_attempts
BEGIN SELECT RAISE(ABORT, 'repair attempts are immutable'); END;
CREATE TRIGGER repair_attempts_no_delete BEFORE DELETE ON repair_attempts
BEGIN SELECT RAISE(ABORT, 'repair attempts are immutable'); END;
CREATE TRIGGER repair_problem_events_no_update BEFORE UPDATE ON repair_problem_events
BEGIN SELECT RAISE(ABORT, 'repair problem events are append-only'); END;
CREATE TRIGGER repair_problem_events_no_delete BEFORE DELETE ON repair_problem_events
BEGIN SELECT RAISE(ABORT, 'repair problem events are append-only'); END;
CREATE TRIGGER repair_problem_heads_no_delete BEFORE DELETE ON repair_problem_heads
BEGIN SELECT RAISE(ABORT, 'repair problem heads cannot be deleted'); END;
CREATE TRIGGER completion_verifications_no_update BEFORE UPDATE ON completion_verifications
BEGIN SELECT RAISE(ABORT, 'completion verifications are immutable'); END;
CREATE TRIGGER completion_verifications_no_delete BEFORE DELETE ON completion_verifications
BEGIN SELECT RAISE(ABORT, 'completion verifications are immutable'); END;
";

const MIGRATION_14: &str = r"
CREATE TABLE turn_attachments(
    attachment_id TEXT PRIMARY KEY,
    exposure_id TEXT NOT NULL UNIQUE REFERENCES external_context_exposures(exposure_id),
    owner_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
    branch_id TEXT NOT NULL REFERENCES branches(branch_id),
    message_id TEXT NOT NULL REFERENCES messages(message_id),
    original_name TEXT NOT NULL CHECK(length(original_name) BETWEEN 1 AND 255),
    relative_path TEXT NOT NULL CHECK(length(relative_path) BETWEEN 1 AND 4096),
    media_type TEXT NOT NULL CHECK(length(media_type) BETWEEN 1 AND 256),
    content_mode TEXT NOT NULL CHECK(content_mode IN ('untrusted_utf8', 'metadata_only')),
    object_sha256 BLOB NOT NULL CHECK(length(object_sha256) = 32),
    object_bytes INTEGER NOT NULL CHECK(object_bytes BETWEEN 0 AND 67108864),
    observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0),
    recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms >= observed_at_ms),
    grants_capability INTEGER NOT NULL CHECK(grants_capability = 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(conversation_id, message_id, relative_path)
) STRICT, WITHOUT ROWID;
CREATE INDEX turn_attachments_by_turn
    ON turn_attachments(owner_id, conversation_id, message_id, relative_path);
CREATE TRIGGER turn_attachments_no_update BEFORE UPDATE ON turn_attachments
BEGIN SELECT RAISE(ABORT, 'turn attachments are immutable'); END;
CREATE TRIGGER turn_attachments_no_delete BEFORE DELETE ON turn_attachments
BEGIN SELECT RAISE(ABORT, 'turn attachments are immutable'); END;
";

const MIGRATION_15: &str = r"
CREATE TABLE resource_pressure_observations(
    observation_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0),
    evidence_sha256 BLOB NOT NULL CHECK(length(evidence_sha256) = 32),
    monitor_identity_sha256 BLOB NOT NULL CHECK(length(monitor_identity_sha256) = 32),
    cgroup_identity_sha256 BLOB NOT NULL CHECK(length(cgroup_identity_sha256) = 32),
    policy_sha256 BLOB NOT NULL CHECK(length(policy_sha256) = 32),
    classification TEXT NOT NULL CHECK(classification IN (
        'healthy', 'degraded', 'pause', 'hard_stop'
    )),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE resource_pressure_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    observation_id TEXT NOT NULL UNIQUE
        REFERENCES resource_pressure_observations(observation_id),
    prior_state TEXT,
    state TEXT NOT NULL CHECK(state IN (
        'healthy', 'degraded', 'background_paused', 'recovering', 'hard_stopped'
    )),
    consecutive_degraded INTEGER NOT NULL CHECK(consecutive_degraded >= 0),
    consecutive_healthy INTEGER NOT NULL CHECK(consecutive_healthy >= 0),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;

CREATE TABLE resource_pressure_head(
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    state TEXT NOT NULL CHECK(state IN (
        'healthy', 'degraded', 'background_paused', 'recovering', 'hard_stopped'
    )),
    consecutive_degraded INTEGER NOT NULL CHECK(consecutive_degraded >= 0),
    consecutive_healthy INTEGER NOT NULL CHECK(consecutive_healthy >= 0),
    last_observation_id TEXT NOT NULL UNIQUE
        REFERENCES resource_pressure_observations(observation_id),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES resource_pressure_events(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;

CREATE TRIGGER resource_pressure_observations_no_update
BEFORE UPDATE ON resource_pressure_observations
BEGIN SELECT RAISE(ABORT, 'resource pressure observations are immutable'); END;
CREATE TRIGGER resource_pressure_observations_no_delete
BEFORE DELETE ON resource_pressure_observations
BEGIN SELECT RAISE(ABORT, 'resource pressure observations are immutable'); END;
CREATE TRIGGER resource_pressure_events_no_update
BEFORE UPDATE ON resource_pressure_events
BEGIN SELECT RAISE(ABORT, 'resource pressure events are append-only'); END;
CREATE TRIGGER resource_pressure_events_no_delete
BEFORE DELETE ON resource_pressure_events
BEGIN SELECT RAISE(ABORT, 'resource pressure events are append-only'); END;
CREATE TRIGGER resource_pressure_head_no_delete BEFORE DELETE ON resource_pressure_head
BEGIN SELECT RAISE(ABORT, 'resource pressure head cannot be deleted'); END;
";

const MIGRATION_16: &str = r"
CREATE TABLE completion_audit_generation_turns(
    audit_id TEXT NOT NULL REFERENCES completion_audit_requests(audit_id),
    generation_ordinal INTEGER NOT NULL CHECK(generation_ordinal BETWEEN 1 AND 65535),
    model_turn_id TEXT NOT NULL UNIQUE REFERENCES model_turn_requests(turn_id),
    request_id TEXT NOT NULL UNIQUE,
    requested_at_ms INTEGER NOT NULL CHECK(requested_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(audit_id, generation_ordinal)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER completion_audit_generation_turns_no_update
BEFORE UPDATE ON completion_audit_generation_turns
BEGIN SELECT RAISE(ABORT, 'completion audit generation turns are immutable'); END;
CREATE TRIGGER completion_audit_generation_turns_no_delete
BEFORE DELETE ON completion_audit_generation_turns
BEGIN SELECT RAISE(ABORT, 'completion audit generation turns are immutable'); END;
";

const MIGRATION_17: &str = r"
CREATE TABLE causal_replans(
    replan_id TEXT PRIMARY KEY,
    goal_id TEXT NOT NULL REFERENCES durable_goals(goal_id),
    exhausted_problem_id TEXT NOT NULL UNIQUE REFERENCES repair_problems(problem_id),
    exhausted_attempt_id TEXT NOT NULL UNIQUE REFERENCES repair_attempts(attempt_id),
    exhausted_candidate_id TEXT NOT NULL UNIQUE REFERENCES completion_candidates(candidate_id),
    exhausted_lineage_sha256 BLOB NOT NULL CHECK(length(exhausted_lineage_sha256) = 32),
    plan_id TEXT NOT NULL,
    prior_plan_revision INTEGER NOT NULL CHECK(prior_plan_revision > 0),
    prior_plan_integrity_sha256 BLOB NOT NULL
        CHECK(length(prior_plan_integrity_sha256) = 32),
    prior_node_id TEXT NOT NULL,
    failure_evidence_sha256 BLOB NOT NULL CHECK(length(failure_evidence_sha256) = 32),
    prior_hypothesis_sha256 BLOB NOT NULL CHECK(length(prior_hypothesis_sha256) = 32),
    new_hypothesis_sha256 BLOB NOT NULL CHECK(length(new_hypothesis_sha256) = 32),
    material_change_kind TEXT NOT NULL CHECK(material_change_kind IN (
        'algorithm', 'dependency', 'tool', 'decomposition', 'interface',
        'model_route', 'researched_technique'
    )),
    material_change_sha256 BLOB NOT NULL CHECK(length(material_change_sha256) = 32),
    discriminating_check_sha256 BLOB NOT NULL
        CHECK(length(discriminating_check_sha256) = 32),
    requirements_sha256 BLOB NOT NULL CHECK(length(requirements_sha256) = 32),
    verifier_identity_sha256 BLOB NOT NULL CHECK(length(verifier_identity_sha256) = 32),
    successor_plan_revision INTEGER NOT NULL CHECK(successor_plan_revision > 1),
    successor_plan_integrity_sha256 BLOB NOT NULL
        CHECK(length(successor_plan_integrity_sha256) = 32),
    source_message_id TEXT NOT NULL UNIQUE REFERENCES messages(message_id),
    inbox_entry_id TEXT NOT NULL UNIQUE REFERENCES inbox(inbox_entry_id),
    source_disposition_id TEXT NOT NULL UNIQUE REFERENCES dispositions(disposition_id),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(goal_id, new_hypothesis_sha256),
    UNIQUE(goal_id, material_change_kind, material_change_sha256,
           discriminating_check_sha256),
    UNIQUE(plan_id, successor_plan_revision),
    FOREIGN KEY(plan_id, prior_plan_revision)
        REFERENCES plan_revisions(plan_id, revision),
    FOREIGN KEY(plan_id, prior_plan_revision, prior_node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id),
    FOREIGN KEY(plan_id, successor_plan_revision)
        REFERENCES plan_revisions(plan_id, revision),
    CHECK(successor_plan_revision = prior_plan_revision + 1),
    CHECK(prior_hypothesis_sha256 != new_hypothesis_sha256)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER causal_replans_no_update BEFORE UPDATE ON causal_replans
BEGIN SELECT RAISE(ABORT, 'causal replans are immutable'); END;
CREATE TRIGGER causal_replans_no_delete BEFORE DELETE ON causal_replans
BEGIN SELECT RAISE(ABORT, 'causal replans are immutable'); END;
";

const MIGRATION_18: &str = r"
CREATE TABLE repair_attempts_v18(
    attempt_id TEXT PRIMARY KEY,
    problem_id TEXT NOT NULL REFERENCES repair_problems(problem_id),
    candidate_id TEXT NOT NULL UNIQUE REFERENCES completion_candidates(candidate_id),
    ordinal INTEGER NOT NULL CHECK(ordinal > 0),
    started_at_ms INTEGER NOT NULL CHECK(started_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(problem_id, ordinal)
) STRICT, WITHOUT ROWID;

INSERT INTO repair_attempts_v18
SELECT * FROM repair_attempts;

CREATE TABLE repair_problem_events_v18(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    problem_id TEXT NOT NULL REFERENCES repair_problems(problem_id),
    event_kind TEXT NOT NULL CHECK(event_kind IN (
        'observed', 'attempt_started', 'attempt_failed', 'resolved', 'aborted', 'exhausted'
    )),
    state TEXT NOT NULL CHECK(state IN ('open', 'resolved', 'aborted', 'exhausted')),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    failed_repairs INTEGER NOT NULL CHECK(failed_repairs >= 0),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;

INSERT INTO repair_problem_events_v18(
    event_seq, event_id, problem_id, event_kind, state, event_count,
    failed_repairs, occurred_at_ms, record_json, integrity_sha256
)
SELECT event_seq, event_id, problem_id, event_kind, state, event_count,
       failed_repairs, occurred_at_ms, record_json, integrity_sha256
FROM repair_problem_events;

CREATE TABLE repair_problem_heads_v18(
    problem_id TEXT PRIMARY KEY REFERENCES repair_problems(problem_id),
    state TEXT NOT NULL CHECK(state IN ('open', 'resolved', 'aborted', 'exhausted')),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    failed_repairs INTEGER NOT NULL CHECK(failed_repairs >= 0),
    current_attempt_id TEXT REFERENCES repair_attempts_v18(attempt_id),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES repair_problem_events_v18(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

INSERT INTO repair_problem_heads_v18
SELECT * FROM repair_problem_heads;

DROP TRIGGER repair_attempts_no_update;
DROP TRIGGER repair_attempts_no_delete;
DROP TRIGGER repair_problem_events_no_update;
DROP TRIGGER repair_problem_events_no_delete;
DROP TRIGGER repair_problem_heads_no_delete;
DROP TABLE repair_problem_heads;
DROP TABLE repair_problem_events;
DROP TABLE repair_attempts;

ALTER TABLE repair_attempts_v18 RENAME TO repair_attempts;
ALTER TABLE repair_problem_events_v18 RENAME TO repair_problem_events;
ALTER TABLE repair_problem_heads_v18 RENAME TO repair_problem_heads;

CREATE INDEX repair_problem_events_by_problem
    ON repair_problem_events(problem_id, event_seq);
CREATE TRIGGER repair_attempts_no_update BEFORE UPDATE ON repair_attempts
BEGIN SELECT RAISE(ABORT, 'repair attempts are immutable'); END;
CREATE TRIGGER repair_attempts_no_delete BEFORE DELETE ON repair_attempts
BEGIN SELECT RAISE(ABORT, 'repair attempts are immutable'); END;
CREATE TRIGGER repair_problem_events_no_update BEFORE UPDATE ON repair_problem_events
BEGIN SELECT RAISE(ABORT, 'repair problem events are append-only'); END;
CREATE TRIGGER repair_problem_events_no_delete BEFORE DELETE ON repair_problem_events
BEGIN SELECT RAISE(ABORT, 'repair problem events are append-only'); END;
CREATE TRIGGER repair_problem_heads_no_delete BEFORE DELETE ON repair_problem_heads
BEGIN SELECT RAISE(ABORT, 'repair problem heads cannot be deleted'); END;
";

const MIGRATION_19: &str = r"
CREATE TABLE model_turn_bindings(
    idempotency_key TEXT PRIMARY KEY,
    turn_id TEXT NOT NULL UNIQUE REFERENCES model_turn_requests(turn_id),
    task_id TEXT NOT NULL,
    lane TEXT NOT NULL CHECK(lane IN ('foreground', 'background')),
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    node_id TEXT NOT NULL,
    request_id TEXT NOT NULL UNIQUE,
    bound_at_ms INTEGER NOT NULL CHECK(bound_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, plan_revision)
        REFERENCES plan_revisions(plan_id, revision),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER model_turn_bindings_no_update BEFORE UPDATE ON model_turn_bindings
BEGIN SELECT RAISE(ABORT, 'model turn bindings are immutable'); END;
CREATE TRIGGER model_turn_bindings_no_delete BEFORE DELETE ON model_turn_bindings
BEGIN SELECT RAISE(ABORT, 'model turn bindings are immutable'); END;
";

const MIGRATION_20: &str = r"
CREATE TABLE model_turn_dispatch_bindings(
    execution_id TEXT PRIMARY KEY,
    turn_id TEXT NOT NULL UNIQUE REFERENCES model_turn_bindings(turn_id),
    dispatch_event_id TEXT NOT NULL UNIQUE REFERENCES model_turn_events(event_id),
    request_id TEXT NOT NULL UNIQUE,
    dispatched_at_ms INTEGER NOT NULL CHECK(dispatched_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER model_turn_dispatch_bindings_no_update
BEFORE UPDATE ON model_turn_dispatch_bindings
BEGIN SELECT RAISE(ABORT, 'model turn dispatch bindings are immutable'); END;
CREATE TRIGGER model_turn_dispatch_bindings_no_delete
BEFORE DELETE ON model_turn_dispatch_bindings
BEGIN SELECT RAISE(ABORT, 'model turn dispatch bindings are immutable'); END;
";

const MIGRATION_21: &str = r"
CREATE TABLE model_turn_terminal_results(
    execution_id TEXT PRIMARY KEY REFERENCES model_turn_dispatch_bindings(execution_id),
    turn_id TEXT NOT NULL UNIQUE REFERENCES model_turn_requests(turn_id),
    request_id TEXT NOT NULL UNIQUE,
    outcome TEXT NOT NULL CHECK(outcome IN (
        'completed', 'failed', 'cancelled', 'timed_out', 'quarantined'
    )),
    completed_at_ms INTEGER NOT NULL CHECK(completed_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER model_turn_terminal_results_no_update
BEFORE UPDATE ON model_turn_terminal_results
BEGIN SELECT RAISE(ABORT, 'model turn terminal results are immutable'); END;
CREATE TRIGGER model_turn_terminal_results_no_delete
BEFORE DELETE ON model_turn_terminal_results
BEGIN SELECT RAISE(ABORT, 'model turn terminal results are immutable'); END;
";

const MIGRATION_22: &str = r"
CREATE TABLE action_attempts_v22(
    attempt_id TEXT PRIMARY KEY,
    controller_action_id TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL,
    lane TEXT NOT NULL CHECK(lane IN ('foreground', 'background')),
    worker_id TEXT NOT NULL REFERENCES worker_registrations(worker_id),
    lease_id TEXT NOT NULL,
    lease_generation INTEGER NOT NULL CHECK(lease_generation > 0),
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    node_id TEXT NOT NULL,
    node_attempt_count INTEGER NOT NULL CHECK(node_attempt_count > 0),
    tool_name TEXT NOT NULL,
    catalog_revision INTEGER NOT NULL CHECK(catalog_revision > 0),
    prepared_at_ms INTEGER NOT NULL CHECK(prepared_at_ms >= 0),
    hard_deadline_at_ms INTEGER NOT NULL CHECK(hard_deadline_at_ms >= prepared_at_ms),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, plan_revision) REFERENCES plan_revisions(plan_id, revision),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id)
) STRICT, WITHOUT ROWID;

INSERT INTO action_attempts_v22 SELECT * FROM action_attempts;

CREATE TABLE action_attempt_events_v22(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    attempt_id TEXT NOT NULL REFERENCES action_attempts_v22(attempt_id),
    state TEXT NOT NULL CHECK(state IN (
        'prepared', 'launched', 'observed', 'verified', 'settled',
        'failed', 'cancelled', 'timed_out', 'quarantined'
    )),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT;

INSERT INTO action_attempt_events_v22 SELECT * FROM action_attempt_events;

CREATE TABLE action_attempt_heads_v22(
    attempt_id TEXT PRIMARY KEY REFERENCES action_attempts_v22(attempt_id),
    state TEXT NOT NULL CHECK(state IN (
        'prepared', 'launched', 'observed', 'verified', 'settled',
        'failed', 'cancelled', 'timed_out', 'quarantined'
    )),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES action_attempt_events_v22(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

INSERT INTO action_attempt_heads_v22 SELECT * FROM action_attempt_heads;

DROP TRIGGER action_attempts_no_update;
DROP TRIGGER action_attempts_no_delete;
DROP TRIGGER action_attempt_events_no_update;
DROP TRIGGER action_attempt_events_no_delete;
DROP TRIGGER action_attempt_heads_no_delete;
DROP TABLE action_attempt_heads;
DROP TABLE action_attempt_events;
DROP TABLE action_attempts;

ALTER TABLE action_attempts_v22 RENAME TO action_attempts;
ALTER TABLE action_attempt_events_v22 RENAME TO action_attempt_events;
ALTER TABLE action_attempt_heads_v22 RENAME TO action_attempt_heads;

CREATE INDEX action_attempt_events_by_attempt
    ON action_attempt_events(attempt_id, event_seq);
CREATE INDEX action_attempts_by_node_attempt
    ON action_attempts(plan_id, plan_revision, node_id, node_attempt_count, prepared_at_ms);
CREATE TRIGGER action_attempts_no_update BEFORE UPDATE ON action_attempts
BEGIN SELECT RAISE(ABORT, 'action attempts are immutable'); END;
CREATE TRIGGER action_attempts_no_delete BEFORE DELETE ON action_attempts
BEGIN SELECT RAISE(ABORT, 'action attempts are immutable'); END;
CREATE TRIGGER action_attempt_events_no_update BEFORE UPDATE ON action_attempt_events
BEGIN SELECT RAISE(ABORT, 'action attempt events are append-only'); END;
CREATE TRIGGER action_attempt_events_no_delete BEFORE DELETE ON action_attempt_events
BEGIN SELECT RAISE(ABORT, 'action attempt events are append-only'); END;
CREATE TRIGGER action_attempt_heads_no_delete BEFORE DELETE ON action_attempt_heads
BEGIN SELECT RAISE(ABORT, 'action attempt heads cannot be deleted'); END;
";

const MIGRATION_23: &str = r"
CREATE TABLE nested_model_turn_bindings(
    parent_action_attempt_id TEXT NOT NULL
        REFERENCES action_attempts(attempt_id),
    child_ordinal INTEGER NOT NULL CHECK(child_ordinal BETWEEN 1 AND 4096),
    operation TEXT NOT NULL CHECK(operation IN (
        'research_plan', 'research_refine', 'research_synthesize',
        'research_assess', 'research_group'
    )),
    operation_attempt INTEGER NOT NULL CHECK(operation_attempt BETWEEN 1 AND 3),
    turn_id TEXT NOT NULL UNIQUE REFERENCES model_turn_bindings(turn_id),
    bound_at_ms INTEGER NOT NULL CHECK(bound_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(parent_action_attempt_id, child_ordinal)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER nested_model_turn_bindings_no_update
BEFORE UPDATE ON nested_model_turn_bindings
BEGIN SELECT RAISE(ABORT, 'nested model turn bindings are immutable'); END;
CREATE TRIGGER nested_model_turn_bindings_no_delete
BEFORE DELETE ON nested_model_turn_bindings
BEGIN SELECT RAISE(ABORT, 'nested model turn bindings are immutable'); END;
";

const MIGRATION_24: &str = r"
CREATE TABLE delivery_profile_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL REFERENCES active_goal_heads(task_id),
    owner_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision >= 1),
    prior_head_sha256 BLOB CHECK(
        prior_head_sha256 IS NULL OR length(prior_head_sha256) = 32
    ),
    profile TEXT NOT NULL CHECK(profile IN ('interactive', 'focused_execution')),
    selected_at_ms INTEGER NOT NULL CHECK(selected_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(task_id, revision),
    CHECK((revision = 1) = (prior_head_sha256 IS NULL))
) STRICT;

CREATE TABLE delivery_profile_heads(
    task_id TEXT PRIMARY KEY REFERENCES active_goal_heads(task_id),
    owner_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision >= 1),
    profile TEXT NOT NULL CHECK(profile IN ('interactive', 'focused_execution')),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES delivery_profile_events(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE INDEX delivery_profile_events_by_task
    ON delivery_profile_events(task_id, revision);
CREATE TRIGGER delivery_profile_events_no_update
BEFORE UPDATE ON delivery_profile_events
BEGIN SELECT RAISE(ABORT, 'delivery profile events are append-only'); END;
CREATE TRIGGER delivery_profile_events_no_delete
BEFORE DELETE ON delivery_profile_events
BEGIN SELECT RAISE(ABORT, 'delivery profile events are append-only'); END;
CREATE TRIGGER delivery_profile_heads_no_delete
BEFORE DELETE ON delivery_profile_heads
BEGIN SELECT RAISE(ABORT, 'delivery profile heads cannot be deleted'); END;
";

const MIGRATION_25: &str = r"
DROP TRIGGER nested_model_turn_bindings_no_update;
DROP TRIGGER nested_model_turn_bindings_no_delete;

CREATE TABLE nested_model_turn_bindings_v25(
    parent_action_attempt_id TEXT NOT NULL
        REFERENCES action_attempts(attempt_id),
    child_ordinal INTEGER NOT NULL CHECK(child_ordinal BETWEEN 1 AND 4096),
    operation TEXT NOT NULL CHECK(operation IN (
        'research_plan', 'research_refine',
        'research_coverage_plan', 'research_coverage_assess',
        'research_scout', 'research_synthesize',
        'research_assess', 'research_group'
    )),
    operation_attempt INTEGER NOT NULL CHECK(operation_attempt BETWEEN 1 AND 3),
    turn_id TEXT NOT NULL UNIQUE REFERENCES model_turn_bindings(turn_id),
    bound_at_ms INTEGER NOT NULL CHECK(bound_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    PRIMARY KEY(parent_action_attempt_id, child_ordinal)
) STRICT, WITHOUT ROWID;

INSERT INTO nested_model_turn_bindings_v25
SELECT * FROM nested_model_turn_bindings;

DROP TABLE nested_model_turn_bindings;
ALTER TABLE nested_model_turn_bindings_v25 RENAME TO nested_model_turn_bindings;

CREATE TRIGGER nested_model_turn_bindings_no_update
BEFORE UPDATE ON nested_model_turn_bindings
BEGIN SELECT RAISE(ABORT, 'nested model turn bindings are immutable'); END;
CREATE TRIGGER nested_model_turn_bindings_no_delete
BEFORE DELETE ON nested_model_turn_bindings
BEGIN SELECT RAISE(ABORT, 'nested model turn bindings are immutable'); END;
";

const MIGRATION_26: &str = r"
CREATE TABLE stage_issues(
    issue_id TEXT PRIMARY KEY,
    fingerprint_sha256 BLOB NOT NULL CHECK(length(fingerprint_sha256) = 32),
    task_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    node_id TEXT NOT NULL,
    node_attempt_count INTEGER NOT NULL CHECK(node_attempt_count > 0),
    source_kind TEXT NOT NULL CHECK(source_kind IN (
        'action_failure', 'controller_rejection'
    )),
    action_attempt_id TEXT REFERENCES action_attempts(attempt_id),
    tool TEXT NOT NULL,
    error_code TEXT,
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id),
    CHECK(
        (source_kind = 'action_failure' AND action_attempt_id IS NOT NULL)
        OR
        (source_kind = 'controller_rejection' AND action_attempt_id IS NULL)
    )
) STRICT, WITHOUT ROWID;

CREATE INDEX stage_issues_by_fingerprint
    ON stage_issues(task_id, node_id, fingerprint_sha256, occurred_at_ms);
CREATE UNIQUE INDEX stage_issues_by_action_attempt
    ON stage_issues(action_attempt_id) WHERE action_attempt_id IS NOT NULL;

CREATE TABLE stage_issue_events(
    event_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    issue_id TEXT NOT NULL REFERENCES stage_issues(issue_id),
    event_kind TEXT NOT NULL CHECK(event_kind IN (
        'recorded', 'verified', 'progressed', 'resolved'
    )),
    phase TEXT NOT NULL CHECK(phase IN (
        'recorded', 'ai_verified', 'partially_fixed', 'fully_fixed'
    )),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    UNIQUE(issue_id, event_count)
) STRICT;

CREATE TABLE stage_issue_heads(
    issue_id TEXT PRIMARY KEY REFERENCES stage_issues(issue_id),
    phase TEXT NOT NULL CHECK(phase IN (
        'recorded', 'ai_verified', 'partially_fixed', 'fully_fixed'
    )),
    event_count INTEGER NOT NULL CHECK(event_count > 0),
    verification TEXT NOT NULL CHECK(verification IN (
        'unverified', 'true', 'false'
    )),
    last_event_id TEXT NOT NULL UNIQUE REFERENCES stage_issue_events(event_id),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER stage_issues_no_update BEFORE UPDATE ON stage_issues
BEGIN SELECT RAISE(ABORT, 'stage issues are immutable'); END;
CREATE TRIGGER stage_issues_no_delete BEFORE DELETE ON stage_issues
BEGIN SELECT RAISE(ABORT, 'stage issues are immutable'); END;
CREATE TRIGGER stage_issue_events_no_update BEFORE UPDATE ON stage_issue_events
BEGIN SELECT RAISE(ABORT, 'stage issue events are append-only'); END;
CREATE TRIGGER stage_issue_events_no_delete BEFORE DELETE ON stage_issue_events
BEGIN SELECT RAISE(ABORT, 'stage issue events are append-only'); END;
CREATE TRIGGER stage_issue_heads_no_delete BEFORE DELETE ON stage_issue_heads
BEGIN SELECT RAISE(ABORT, 'stage issue heads cannot be deleted'); END;
";

// Preserve every historical record, digest, event and foreign-key reference.
const MIGRATION_27: &str = r"
CREATE TABLE stage_issues_v27(
    issue_id TEXT PRIMARY KEY,
    fingerprint_sha256 BLOB NOT NULL CHECK(length(fingerprint_sha256) = 32),
    task_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    plan_revision INTEGER NOT NULL CHECK(plan_revision > 0),
    node_id TEXT NOT NULL,
    node_attempt_count INTEGER NOT NULL CHECK(node_attempt_count > 0),
    source_kind TEXT NOT NULL CHECK(source_kind IN (
        'action_failure', 'controller_rejection', 'implementation_finding'
    )),
    action_attempt_id TEXT REFERENCES action_attempts(attempt_id),
    tool TEXT NOT NULL,
    error_code TEXT,
    occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
    record_json TEXT NOT NULL CHECK(json_valid(record_json)),
    integrity_sha256 BLOB NOT NULL CHECK(length(integrity_sha256) = 32),
    FOREIGN KEY(plan_id, plan_revision, node_id)
        REFERENCES plan_nodes(plan_id, plan_revision, node_id),
    CHECK(
        (source_kind = 'action_failure' AND action_attempt_id IS NOT NULL)
        OR
        (source_kind IN ('controller_rejection', 'implementation_finding') AND action_attempt_id IS NULL)
    )
) STRICT, WITHOUT ROWID;

INSERT INTO stage_issues_v27 SELECT * FROM stage_issues;
DROP TABLE stage_issues;
ALTER TABLE stage_issues_v27 RENAME TO stage_issues;
CREATE INDEX stage_issues_by_fingerprint
    ON stage_issues(task_id, node_id, fingerprint_sha256, occurred_at_ms);
CREATE UNIQUE INDEX stage_issues_by_action_attempt
    ON stage_issues(action_attempt_id) WHERE action_attempt_id IS NOT NULL;
CREATE TRIGGER stage_issues_no_update BEFORE UPDATE ON stage_issues
BEGIN SELECT RAISE(ABORT, 'stage issues are immutable'); END;
CREATE TRIGGER stage_issues_no_delete BEFORE DELETE ON stage_issues
BEGIN SELECT RAISE(ABORT, 'stage issues are immutable'); END;
";

const DROP_CONVERSATION_PURGE_DELETE_GUARDS: &str = r"
DROP TRIGGER conversations_no_delete;
DROP TRIGGER branches_no_delete;
DROP TRIGGER messages_no_delete;
DROP TRIGGER external_context_exposures_no_delete;
DROP TRIGGER turn_attachments_no_delete;
DROP TRIGGER time_contexts_no_delete;
DROP TRIGGER inbox_no_delete;
DROP TRIGGER dispositions_no_delete;
DROP TRIGGER curation_events_no_delete;
DROP TRIGGER topic_observations_no_delete;
DROP TRIGGER topic_review_events_no_delete;
DROP TRIGGER capsules_no_delete;
DROP TRIGGER compaction_revisions_no_delete;
DROP TRIGGER compaction_blocks_no_delete;
DROP TRIGGER compaction_events_no_delete;
DROP TRIGGER compaction_heads_no_delete;
DROP TRIGGER working_context_artifacts_no_delete;
DROP TRIGGER working_context_artifact_sources_no_delete;
DROP TRIGGER working_context_artifact_events_no_delete;
DROP TRIGGER working_context_artifact_heads_no_delete;
DROP TRIGGER retrieval_audits_no_delete;
";

const RESTORE_CONVERSATION_PURGE_DELETE_GUARDS: &str = r"
CREATE TRIGGER conversations_no_delete BEFORE DELETE ON conversations
BEGIN SELECT RAISE(ABORT, 'conversations are immutable'); END;
CREATE TRIGGER branches_no_delete BEFORE DELETE ON branches
BEGIN SELECT RAISE(ABORT, 'branches are immutable'); END;
CREATE TRIGGER messages_no_delete BEFORE DELETE ON messages
BEGIN SELECT RAISE(ABORT, 'messages are immutable'); END;
CREATE TRIGGER external_context_exposures_no_delete
BEFORE DELETE ON external_context_exposures
BEGIN SELECT RAISE(ABORT, 'external context exposures are append-only'); END;
CREATE TRIGGER turn_attachments_no_delete BEFORE DELETE ON turn_attachments
BEGIN SELECT RAISE(ABORT, 'turn attachments are immutable'); END;
CREATE TRIGGER time_contexts_no_delete BEFORE DELETE ON time_contexts
BEGIN SELECT RAISE(ABORT, 'time contexts are immutable'); END;
CREATE TRIGGER inbox_no_delete BEFORE DELETE ON inbox
BEGIN SELECT RAISE(ABORT, 'inbox entries are immutable'); END;
CREATE TRIGGER dispositions_no_delete BEFORE DELETE ON dispositions
BEGIN SELECT RAISE(ABORT, 'dispositions are immutable'); END;
CREATE TRIGGER curation_events_no_delete BEFORE DELETE ON curation_events
BEGIN SELECT RAISE(ABORT, 'curation events are append-only'); END;
CREATE TRIGGER topic_observations_no_delete BEFORE DELETE ON topic_observations
BEGIN SELECT RAISE(ABORT, 'topic observations are append-only'); END;
CREATE TRIGGER topic_review_events_no_delete BEFORE DELETE ON topic_review_events
BEGIN SELECT RAISE(ABORT, 'topic review events are append-only'); END;
CREATE TRIGGER capsules_no_delete BEFORE DELETE ON capsules
BEGIN SELECT RAISE(ABORT, 'capsules are immutable'); END;
CREATE TRIGGER compaction_revisions_no_delete BEFORE DELETE ON compaction_revisions
BEGIN SELECT RAISE(ABORT, 'compaction revisions are immutable'); END;
CREATE TRIGGER compaction_blocks_no_delete BEFORE DELETE ON compaction_blocks
BEGIN SELECT RAISE(ABORT, 'compaction blocks are immutable'); END;
CREATE TRIGGER compaction_events_no_delete BEFORE DELETE ON compaction_events
BEGIN SELECT RAISE(ABORT, 'compaction events are append-only'); END;
CREATE TRIGGER compaction_heads_no_delete BEFORE DELETE ON compaction_heads
BEGIN SELECT RAISE(ABORT, 'compaction heads cannot be deleted'); END;
CREATE TRIGGER working_context_artifacts_no_delete BEFORE DELETE ON working_context_artifacts
BEGIN SELECT RAISE(ABORT, 'working-context artifacts are immutable'); END;
CREATE TRIGGER working_context_artifact_sources_no_delete
BEFORE DELETE ON working_context_artifact_sources
BEGIN SELECT RAISE(ABORT, 'working-context artifact sources are immutable'); END;
CREATE TRIGGER working_context_artifact_events_no_delete
BEFORE DELETE ON working_context_artifact_events
BEGIN SELECT RAISE(ABORT, 'working-context artifact events are append-only'); END;
CREATE TRIGGER working_context_artifact_heads_no_delete
BEFORE DELETE ON working_context_artifact_heads
BEGIN SELECT RAISE(ABORT, 'working-context artifact heads cannot be deleted'); END;
CREATE TRIGGER retrieval_audits_no_delete BEFORE DELETE ON retrieval_audits
BEGIN SELECT RAISE(ABORT, 'retrieval audits are immutable'); END;
";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryStoreOptions {
    pub busy_timeout: Duration,
}

impl Default for MemoryStoreOptions {
    fn default() -> Self {
        Self {
            busy_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreIntegrityReport {
    pub sqlite_version: String,
    pub integrity_result: String,
    pub foreign_key_violations: usize,
    pub secure_delete: bool,
    pub memory_fts_secure_delete: bool,
    pub knowledge_fts_secure_delete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct LogicalIntegrityReport {
    pub memory_controls: usize,
    pub memory_control_events: usize,
    pub memory_storage_quotas: usize,
    pub memory_storage_quota_events: usize,
    pub conversation_deletion_tombstones: usize,
    pub conversations: usize,
    pub branches: usize,
    pub messages: usize,
    pub external_context_exposures: usize,
    pub turn_attachments: usize,
    pub curation_states: usize,
    pub curation_events: usize,
    pub owner_time_contexts: usize,
    pub inbox_entries: usize,
    pub dispositions: usize,
    pub memory_versions: usize,
    pub memory_topics: usize,
    pub topic_observations: usize,
    pub topic_review_events: usize,
    pub knowledge_versions: usize,
    pub source_deletion_tombstones: usize,
    pub retrieval_audits: usize,
    pub capsules: usize,
    pub compaction_revisions: usize,
    pub compaction_blocks: usize,
    pub compaction_heads: usize,
    pub compaction_events: usize,
    pub working_context_artifacts: usize,
    pub working_context_artifact_sources: usize,
    pub working_context_artifact_events: usize,
    pub durable_goals: usize,
    pub plan_revisions: usize,
    pub plan_nodes: usize,
    pub plan_node_dependencies: usize,
    pub plan_heads: usize,
    pub active_goal_heads: usize,
    pub plan_revision_events: usize,
    pub plan_node_heads: usize,
    pub plan_node_events: usize,
    pub causal_replans: usize,
    pub delivery_profile_events: usize,
    pub delivery_profile_heads: usize,
    pub worker_registrations: usize,
    pub worker_lease_events: usize,
    pub worker_lease_heads: usize,
    pub worker_checkpoints: usize,
    pub worker_checkpoint_heads: usize,
    pub model_turn_bindings: usize,
    pub nested_model_turn_bindings: usize,
    pub model_turn_dispatch_bindings: usize,
    pub model_turn_terminal_results: usize,
    pub model_turn_requests: usize,
    pub model_turn_events: usize,
    pub model_turn_heads: usize,
    pub model_permit_heads: usize,
    pub notification_events: usize,
    pub notification_ack_events: usize,
    pub notification_delivery_heads: usize,
    pub resource_pressure_observations: usize,
    pub resource_pressure_events: usize,
    pub resource_pressure_heads: usize,
    pub action_attempts: usize,
    pub action_attempt_events: usize,
    pub action_attempt_heads: usize,
    pub stage_issues: usize,
    pub stage_issue_events: usize,
    pub stage_issue_heads: usize,
    pub completion_candidates: usize,
    pub completion_audit_requests: usize,
    pub completion_audit_generation_turns: usize,
    pub completion_audit_results: usize,
    pub repair_problems: usize,
    pub repair_attempts: usize,
    pub repair_problem_events: usize,
    pub repair_problem_heads: usize,
    pub completion_verifications: usize,
    pub logical_state_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalCheckpointReport {
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

pub struct MemoryStore {
    pub(crate) connection: Connection,
}

impl MemoryStore {
    /// Open or create the Stage 5 store and apply its owned migrations.
    ///
    /// # Errors
    ///
    /// Fails for unsafe paths, invalid options, unexpected database identity,
    /// newer schemas, or `SQLite` migration/configuration errors.
    pub fn open(path: impl AsRef<Path>, migration_time_ms: i64) -> Result<Self, MemoryStoreError> {
        Self::open_with_options(path, migration_time_ms, MemoryStoreOptions::default())
    }

    /// Open with explicit bounded contention settings.
    ///
    /// # Errors
    ///
    /// Fails under the same conditions as [`Self::open`] or for a zero timeout.
    pub fn open_with_options(
        path: impl AsRef<Path>,
        migration_time_ms: i64,
        options: MemoryStoreOptions,
    ) -> Result<Self, MemoryStoreError> {
        if migration_time_ms < 0 || options.busy_timeout.is_zero() {
            return Err(MemoryStoreError::InvalidInput("store options"));
        }
        let path = path.as_ref();
        prepare_private_database(path)?;
        let mut connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(options.busy_timeout)?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        let application_id: i64 =
            connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
        if application_id == 0 {
            connection.pragma_update(None, "application_id", APPLICATION_ID)?;
        } else if application_id != APPLICATION_ID {
            return Err(MemoryStoreError::WrongApplicationId { application_id });
        }
        apply_migrations(&mut connection, migration_time_ms)?;
        configure_secure_deletion(&connection)?;
        Ok(Self { connection })
    }

    /// Return database and referential integrity observations.
    ///
    /// # Errors
    ///
    /// Returns an `SQLite` error if either integrity query fails.
    pub fn integrity_report(&self) -> Result<StoreIntegrityReport, MemoryStoreError> {
        let sqlite_version = self
            .connection
            .query_row("SELECT sqlite_version()", [], |row| row.get(0))?;
        let integrity_result = self
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        let mut statement = self.connection.prepare("PRAGMA foreign_key_check")?;
        let foreign_key_violations = statement.query_map([], |_| Ok(()))?.count();
        let (secure_delete, memory_fts_secure_delete, knowledge_fts_secure_delete) =
            secure_deletion_settings(&self.connection)?;
        Ok(StoreIntegrityReport {
            sqlite_version,
            integrity_result,
            foreign_key_violations,
            secure_delete,
            memory_fts_secure_delete,
            knowledge_fts_secure_delete,
        })
    }

    /// Verify application-level digests, mandatory owner-message companions,
    /// current search projections, capsule evidence, and stored typed records.
    ///
    /// # Errors
    ///
    /// Fails closed on malformed JSON/identities, a digest or projection
    /// mismatch, missing atomic companion rows, missing capsule evidence, or a
    /// database error.
    #[allow(clippy::too_many_lines)] // Keep the cross-table audit order explicit.
    pub fn logical_integrity_report(
        &self,
        evidence: &EvidenceStore,
    ) -> Result<LogicalIntegrityReport, MemoryStoreError> {
        let (memory_controls, memory_control_events) = audit_memory_controls(&self.connection)?;
        let (memory_storage_quotas, memory_storage_quota_events) =
            audit_storage_quotas(&self.connection)?;
        let conversation_deletion_tombstones =
            audit_conversation_deletion_tombstones(&self.connection)?;
        let conversation_rows = collect_text_rows(
            &self.connection,
            "SELECT record_json FROM conversations ORDER BY conversation_id",
        )?;
        for record_json in &conversation_rows {
            let record: ConversationRecord = serde_json::from_str(record_json)?;
            ensure_conversation_scope(&self.connection, record.conversation_id, &record.scope)?;
            load_memory_controls(&self.connection, record.scope.owner_id, None)?;
            load_memory_controls(
                &self.connection,
                record.scope.owner_id,
                record.scope.profile_id,
            )?;
        }

        let branches = audit_branches(&self.connection)?;
        let (messages, owner_time_contexts) = audit_messages(self)?;
        let external_context_exposures = audit_external_context_exposures(&self.connection)?;
        let turn_attachments = audit_turn_attachments(&self.connection, evidence)?;
        let (curation_states, curation_events) = audit_curation(&self.connection)?;
        let inbox_entries = audit_inbox(&self.connection)?;
        let dispositions = audit_dispositions(&self.connection)?;

        let memory_versions = collect_version_ids(
            &self.connection,
            "SELECT memory_id, version FROM memory_versions ORDER BY memory_id, version",
        )?;
        for (stable_id, version) in &memory_versions {
            load_memory_version(&self.connection, parse_memory_id(stable_id)?, *version)?;
        }
        let (memory_topics, topic_observations, topic_review_events) =
            audit_memory_topics(&self.connection)?;
        let knowledge_versions = collect_version_ids(
            &self.connection,
            "SELECT knowledge_id, version
             FROM knowledge_versions ORDER BY knowledge_id, version",
        )?;
        for (stable_id, version) in &knowledge_versions {
            load_knowledge_version(&self.connection, parse_knowledge_id(stable_id)?, *version)?;
        }
        let source_deletion_tombstones = audit_source_deletion_tombstones(&self.connection)?;
        verify_memory_state_projection(&self.connection, &memory_versions)?;
        verify_knowledge_state_projection(&self.connection, &knowledge_versions)?;
        verify_fts_projection(&self.connection, "memory")?;
        verify_fts_projection(&self.connection, "knowledge")?;
        let retrieval_audits = audit_retrieval_audits(&self.connection)?;

        let capsule_rows = collect_pairs(
            &self.connection,
            "SELECT record_json, integrity_sha256 FROM capsules ORDER BY task_id, version",
        )?;
        for (record_json, digest) in &capsule_rows {
            let record: CapsuleHead = serde_json::from_str(record_json)?;
            let digest = decode_digest(digest)?;
            if record.integrity_sha256 != digest || digest_capsule_record(&record)? != digest {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            verify_capsule_projection(&self.connection, &record)?;
        }
        let current_capsules = collect_text_rows(
            &self.connection,
            "SELECT c.record_json FROM capsule_heads h
             JOIN capsules c ON c.capsule_id = h.capsule_id ORDER BY h.task_id",
        )?;
        for record_json in current_capsules {
            let record: CapsuleHead = serde_json::from_str(&record_json)?;
            self.load_capsule(
                record.task_state.task_id,
                &record.scope,
                &record.task_state.workspace_revision,
                evidence,
            )?;
        }
        let (compaction_revisions, compaction_blocks, compaction_heads, compaction_events) =
            audit_compactions(&self.connection)?;
        let (
            working_context_artifacts,
            working_context_artifact_sources,
            working_context_artifact_events,
        ) = audit_working_context_artifacts(&self.connection, evidence)?;
        let coordination = crate::coordination::audit_coordination(&self.connection, evidence)?;
        let delivery = crate::delivery::audit_delivery_profiles(&self.connection)?;
        let workers = crate::worker::audit_workers(self, evidence)?;
        let scheduler = crate::scheduler::audit_scheduler(self, evidence)?;
        let pressure = crate::pressure::audit_pressure(self, evidence)?;
        let attempts = crate::attempt::audit_action_attempts(self, evidence)?;
        let stage_issues = crate::stage_issue::audit_stage_issues(self, evidence)?;
        let completion = crate::completion::audit_completion(self, evidence)?;
        let logical_state_sha256 = logical_state_digest(&self.connection)?;

        Ok(LogicalIntegrityReport {
            memory_controls,
            memory_control_events,
            memory_storage_quotas,
            memory_storage_quota_events,
            conversation_deletion_tombstones,
            conversations: conversation_rows.len(),
            branches,
            messages,
            external_context_exposures,
            turn_attachments,
            curation_states,
            curation_events,
            owner_time_contexts,
            inbox_entries,
            dispositions,
            memory_versions: memory_versions.len(),
            memory_topics,
            topic_observations,
            topic_review_events,
            knowledge_versions: knowledge_versions.len(),
            source_deletion_tombstones,
            retrieval_audits,
            capsules: capsule_rows.len(),
            compaction_revisions,
            compaction_blocks,
            compaction_heads,
            compaction_events,
            working_context_artifacts,
            working_context_artifact_sources,
            working_context_artifact_events,
            durable_goals: coordination.durable_goals,
            plan_revisions: coordination.plan_revisions,
            plan_nodes: coordination.plan_nodes,
            plan_node_dependencies: coordination.plan_node_dependencies,
            plan_heads: coordination.plan_heads,
            active_goal_heads: coordination.active_goal_heads,
            plan_revision_events: coordination.plan_revision_events,
            plan_node_heads: coordination.plan_node_heads,
            plan_node_events: coordination.plan_node_events,
            causal_replans: coordination.causal_replans,
            delivery_profile_events: delivery.events,
            delivery_profile_heads: delivery.heads,
            worker_registrations: workers.registrations,
            worker_lease_events: workers.lease_events,
            worker_lease_heads: workers.lease_heads,
            worker_checkpoints: workers.checkpoints,
            worker_checkpoint_heads: workers.checkpoint_heads,
            model_turn_bindings: scheduler.turn_bindings,
            nested_model_turn_bindings: scheduler.nested_turn_bindings,
            model_turn_dispatch_bindings: scheduler.turn_dispatch_bindings,
            model_turn_terminal_results: scheduler.turn_terminal_results,
            model_turn_requests: scheduler.turn_requests,
            model_turn_events: scheduler.turn_events,
            model_turn_heads: scheduler.turn_heads,
            model_permit_heads: scheduler.permit_heads,
            notification_events: scheduler.notification_events,
            notification_ack_events: scheduler.notification_ack_events,
            notification_delivery_heads: scheduler.notification_delivery_heads,
            resource_pressure_observations: pressure.observations,
            resource_pressure_events: pressure.events,
            resource_pressure_heads: pressure.heads,
            action_attempts: attempts.attempts,
            action_attempt_events: attempts.events,
            action_attempt_heads: attempts.heads,
            stage_issues: stage_issues.issues,
            stage_issue_events: stage_issues.events,
            stage_issue_heads: stage_issues.heads,
            completion_candidates: completion.candidates,
            completion_audit_requests: completion.audit_requests,
            completion_audit_generation_turns: completion.audit_generation_turns,
            completion_audit_results: completion.audit_results,
            repair_problems: completion.repair_problems,
            repair_attempts: completion.repair_attempts,
            repair_problem_events: completion.repair_events,
            repair_problem_heads: completion.repair_heads,
            completion_verifications: completion.verifications,
            logical_state_sha256,
        })
    }

    /// Attempt a passive WAL checkpoint without blocking active readers.
    ///
    /// # Errors
    ///
    /// Returns an error if `SQLite` cannot run the checkpoint.
    pub fn checkpoint(&self) -> Result<WalCheckpointReport, MemoryStoreError> {
        let (_, log_frames, checkpointed_frames) =
            self.connection
                .pragma_query_value(None, "wal_checkpoint", |row| {
                    Ok((row.get::<_, i64>(0)?, row.get(1)?, row.get(2)?))
                })?;
        Ok(WalCheckpointReport {
            log_frames,
            checkpointed_frames,
        })
    }

    fn truncate_checkpoint(&self) -> Result<WalCheckpointReport, MemoryStoreError> {
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
            self.connection
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
        if busy != 0 {
            return Err(MemoryStoreError::CheckpointBusy {
                log_frames,
                checkpointed_frames,
            });
        }
        Ok(WalCheckpointReport {
            log_frames,
            checkpointed_frames,
        })
    }

    /// Checkpoint and truncate the WAL, failing if an active reader prevents a
    /// complete checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error for an `SQLite` failure or a busy checkpoint.
    pub fn checkpoint_truncate(&self) -> Result<WalCheckpointReport, MemoryStoreError> {
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
            self.connection
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
        if busy != 0 {
            return Err(MemoryStoreError::CheckpointBusy {
                log_frames,
                checkpointed_frames,
            });
        }
        Ok(WalCheckpointReport {
            log_frames,
            checkpointed_frames,
        })
    }

    /// Create a private, non-overwriting online backup and verify its database
    /// identity, schema, integrity, and foreign keys before returning.
    ///
    /// # Errors
    ///
    /// Returns an error when the destination exists, cannot be created safely,
    /// backup fails, or the copied database does not verify.
    pub fn backup_to(&self, destination: impl AsRef<Path>) -> Result<(), MemoryStoreError> {
        let destination = destination.as_ref();
        if destination.exists() {
            return Err(MemoryStoreError::BackupExists(destination.to_owned()));
        }
        prepare_private_database(destination)?;
        self.connection.backup(MAIN_DB, destination, None)?;
        let restored = Connection::open_with_flags(
            destination,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let application_id: i64 =
            restored.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let schema_version: i64 =
            restored.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if application_id != APPLICATION_ID || schema_version != SCHEMA_VERSION {
            return Err(MemoryStoreError::BackupIdentity {
                application_id,
                schema_version,
            });
        }
        let integrity_result: String =
            restored.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        let foreign_key_violations = restored
            .prepare("PRAGMA foreign_key_check")?
            .query_map([], |_| Ok(()))?
            .count();
        if integrity_result != "ok" || foreign_key_violations != 0 {
            return Err(MemoryStoreError::BackupIntegrity {
                result: integrity_result,
                foreign_key_violations,
            });
        }
        // FlushFileBuffers on Windows requires a write-capable handle. This
        // opens the already-private verified backup without creating/truncating it.
        #[cfg(windows)]
        let backup_file = std::fs::OpenOptions::new().read(true).write(true).open(destination)?;
        #[cfg(not(windows))]
        let backup_file = std::fs::File::open(destination)?;
        backup_file.sync_all()?;
        sync_directory(
            destination
                .parent()
                .ok_or_else(|| MemoryStoreError::InvalidPath(destination.to_owned()))?,
        )?;
        Ok(())
    }

    /// Load and verify one owner's persisted logical storage ceiling.
    ///
    /// # Errors
    ///
    /// Returns not-found for an owner with no durable memory control plane and
    /// fails closed for malformed, out-of-range, or digest-mismatched state.
    pub fn storage_quota(&self, owner_id: OwnerId) -> Result<MemoryStorageQuota, MemoryStoreError> {
        if !owner_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("storage quota owner"));
        }
        load_storage_quota(&self.connection, owner_id)
    }

    /// Measure deterministic owner-scoped logical usage under the documented
    /// Stage 5 inclusion/exclusion policy.
    ///
    /// # Errors
    ///
    /// Fails for an invalid identity/time, missing quota, overflow, malformed
    /// persisted state, or a database error.
    pub fn storage_usage(
        &self,
        owner_id: OwnerId,
        measured_at_ms: i64,
    ) -> Result<MemoryStorageUsage, MemoryStoreError> {
        if !owner_id.is_v7() || measured_at_ms < 0 {
            return Err(MemoryStoreError::InvalidInput("storage usage"));
        }
        measure_storage_usage(&self.connection, owner_id, measured_at_ms)
    }

    /// Compare-and-swap an owner storage ceiling.
    ///
    /// Lowering below current measured use fails. Raising the ceiling and
    /// corrective/cleanup operations remain available even while over quota.
    ///
    /// # Errors
    ///
    /// Rejects invalid bounds, stale revisions, a ceiling below current use,
    /// integrity failures, and database errors.
    pub fn update_storage_quota(
        &mut self,
        update: &MemoryStorageQuotaUpdate,
    ) -> Result<MemoryStorageQuota, MemoryStoreError> {
        validate_storage_quota_update(update)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior = load_storage_quota(&transaction, update.owner_id)?;
        if prior.version != update.expected_version
            || prior.integrity_sha256 != update.expected_integrity_sha256
            || update.occurred_at_ms < prior.updated_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let usage = measure_storage_usage(&transaction, update.owner_id, update.occurred_at_ms)?;
        ensure_quota_not_below_usage(update.limit_bytes, usage.total_counted_bytes)?;
        let mut quota =
            MemoryStorageQuota {
                owner_id: update.owner_id,
                version: prior.version.checked_add(1).ok_or(
                    MemoryStoreError::InvalidStoredValue("storage quota version"),
                )?,
                limit_bytes: update.limit_bytes,
                updated_at_ms: update.occurred_at_ms,
                integrity_sha256: Sha256Digest::from_bytes([0; 32]),
            };
        quota.integrity_sha256 = digest_storage_quota(&quota)?;
        let changed = transaction.execute(
            "UPDATE memory_storage_quotas
             SET version = ?2, limit_bytes = ?3, updated_at_ms = ?4,
                 record_json = ?5, integrity_sha256 = ?6
             WHERE owner_id = ?1 AND version = ?7 AND integrity_sha256 = ?8",
            params![
                quota.owner_id.to_string(),
                u64_to_i64(quota.version)?,
                u64_to_i64(quota.limit_bytes)?,
                quota.updated_at_ms,
                checked_json(&quota)?,
                quota.integrity_sha256.as_bytes().as_slice(),
                u64_to_i64(prior.version)?,
                prior.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
        if changed != 1 {
            return Err(MemoryStoreError::StaleRevision);
        }
        append_storage_quota_event(&transaction, update.event_id, &quota, "updated")?;
        transaction.commit()?;
        Ok(quota)
    }
}

fn validate_storage_quota_limit(limit_bytes: u64) -> Result<(), MemoryStoreError> {
    if !(MIN_MEMORY_STORAGE_QUOTA_BYTES..=MAX_MEMORY_STORAGE_QUOTA_BYTES).contains(&limit_bytes) {
        return Err(MemoryStoreError::InvalidInput("storage quota limit"));
    }
    Ok(())
}

fn validate_storage_quota_update(
    update: &MemoryStorageQuotaUpdate,
) -> Result<(), MemoryStoreError> {
    if !update.owner_id.is_v7()
        || !update.event_id.is_v7()
        || update.expected_version == 0
        || update.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("storage quota update"));
    }
    validate_storage_quota_limit(update.limit_bytes)
}

fn digest_storage_quota(quota: &MemoryStorageQuota) -> Result<Sha256Digest, MemoryStoreError> {
    Ok(Sha256Digest::hash(
        checked_json(&(
            quota.owner_id,
            quota.version,
            quota.limit_bytes,
            quota.updated_at_ms,
        ))?
        .as_bytes(),
    ))
}

fn load_storage_quota(
    connection: &Connection,
    owner_id: OwnerId,
) -> Result<MemoryStorageQuota, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT version, limit_bytes, updated_at_ms, record_json, integrity_sha256
             FROM memory_storage_quotas WHERE owner_id = ?1",
            [owner_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let quota: MemoryStorageQuota = serde_json::from_str(&stored.3)?;
    let digest = decode_digest(&stored.4)?;
    if quota.owner_id != owner_id
        || quota.version != i64_to_u64(stored.0, "storage quota version")?
        || quota.limit_bytes != i64_to_u64(stored.1, "storage quota limit")?
        || quota.updated_at_ms != stored.2
        || quota.integrity_sha256 != digest
        || digest_storage_quota(&quota)? != digest
        || validate_storage_quota_limit(quota.limit_bytes).is_err()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(quota)
}

fn append_storage_quota_event(
    transaction: &Transaction<'_>,
    event_id: EventId,
    quota: &MemoryStorageQuota,
    event_kind: &'static str,
) -> Result<(), MemoryStoreError> {
    let payload = checked_json(&serde_json::json!({
        "integrity_sha256": quota.integrity_sha256,
        "limit_bytes": quota.limit_bytes,
        "version": quota.version,
    }))?;
    transaction.execute(
        "INSERT INTO memory_storage_quota_events(
            event_id, owner_id, version, event_kind, occurred_at_ms, payload_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            event_id.to_string(),
            quota.owner_id.to_string(),
            u64_to_i64(quota.version)?,
            event_kind,
            quota.updated_at_ms,
            payload,
        ],
    )?;
    Ok(())
}

fn ensure_storage_quota(
    transaction: &Transaction<'_>,
    owner_id: OwnerId,
    occurred_at_ms: i64,
) -> Result<MemoryStorageQuota, MemoryStoreError> {
    let exists: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM memory_storage_quotas WHERE owner_id = ?1)",
        [owner_id.to_string()],
        |row| row.get(0),
    )?;
    if exists {
        return load_storage_quota(transaction, owner_id);
    }
    let mut quota = MemoryStorageQuota {
        owner_id,
        version: 1,
        limit_bytes: DEFAULT_MEMORY_STORAGE_QUOTA_BYTES,
        updated_at_ms: occurred_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    quota.integrity_sha256 = digest_storage_quota(&quota)?;
    transaction.execute(
        "INSERT INTO memory_storage_quotas(
            owner_id, version, limit_bytes, updated_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            owner_id.to_string(),
            u64_to_i64(quota.version)?,
            u64_to_i64(quota.limit_bytes)?,
            quota.updated_at_ms,
            checked_json(&quota)?,
            quota.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    append_storage_quota_event(transaction, EventId::new(), &quota, "created")?;
    Ok(quota)
}

fn logical_json_bytes(
    connection: &Connection,
    sql: &str,
    owner_id: OwnerId,
) -> Result<u64, MemoryStoreError> {
    let bytes: i64 = connection.query_row(sql, [owner_id.to_string()], |row| row.get(0))?;
    Ok(i64_to_u64(bytes, "logical storage bytes")?)
}

fn checked_usage_sum(parts: &[u64]) -> Result<u64, MemoryStoreError> {
    parts.iter().try_fold(0_u64, |total, part| {
        total
            .checked_add(*part)
            .ok_or(MemoryStoreError::InvalidStoredValue(
                "logical storage total",
            ))
    })
}

#[allow(clippy::too_many_lines)] // Keep the documented inclusion policy visible as SQL.
fn measure_storage_usage(
    connection: &Connection,
    owner_id: OwnerId,
    measured_at_ms: i64,
) -> Result<MemoryStorageUsage, MemoryStoreError> {
    let quota = load_storage_quota(connection, owner_id)?;
    let memory_bytes = checked_usage_sum(&[
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(record_json AS BLOB)) + 32), 0)
             FROM memory_versions WHERE owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(t.record_json AS BLOB)) + 32), 0)
             FROM memory_topics t JOIN memory_versions v
               ON v.memory_id = t.current_memory_id
              AND v.version = t.current_memory_version
             WHERE v.owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(o.record_json AS BLOB)) + 32), 0)
             FROM topic_observations o JOIN conversations c
               ON c.conversation_id = o.conversation_id
             WHERE c.owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(r.record_json AS BLOB)) + 32), 0)
             FROM topic_review_events r JOIN memory_topics t ON t.topic_id = r.topic_id
             JOIN memory_versions v ON v.memory_id = t.current_memory_id
              AND v.version = t.current_memory_version
             WHERE v.owner_id = ?1",
            owner_id,
        )?,
    ])?;
    let new_knowledge_bytes = logical_json_bytes(
        connection,
        "SELECT COALESCE(SUM(length(CAST(record_json AS BLOB)) + 32), 0)
         FROM knowledge_versions WHERE owner_id = ?1",
        owner_id,
    )?;
    let control_bytes = checked_usage_sum(&[
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(record_json AS BLOB)) + 32), 0)
             FROM memory_controls WHERE owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(e.payload_json AS BLOB))), 0)
             FROM memory_control_events e JOIN memory_controls c
               ON c.control_key = e.control_key WHERE c.owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(record_json AS BLOB)) + 32), 0)
             FROM external_context_exposures WHERE owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(e.payload_json AS BLOB))), 0)
             FROM curation_events e JOIN conversations c
               ON c.conversation_id = e.conversation_id WHERE c.owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(d.record_json AS BLOB)) + 32), 0)
             FROM dispositions d JOIN inbox i ON i.inbox_entry_id = d.inbox_entry_id
             JOIN conversations c ON c.conversation_id = i.conversation_id
             WHERE c.owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(record_json AS BLOB)) + 32), 0)
             FROM source_deletion_tombstones WHERE owner_id = ?1",
            owner_id,
        )?,
    ])?;
    let continuation_bytes = checked_usage_sum(&[
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(record_json AS BLOB)) + 32), 0)
             FROM capsules WHERE owner_id = ?1",
            owner_id,
        )?,
        logical_json_bytes(
            connection,
            "SELECT COALESCE(SUM(length(CAST(record_json AS BLOB)) + 32), 0)
             FROM compaction_revisions WHERE owner_id = ?1",
            owner_id,
        )?,
    ])?;
    let compressed_working_context_bytes = logical_json_bytes(
        connection,
        "SELECT COALESCE(SUM(compressed_bytes + length(CAST(record_json AS BLOB)) + 32), 0)
         FROM working_context_artifacts WHERE owner_id = ?1",
        owner_id,
    )?;
    let total_counted_bytes = checked_usage_sum(&[
        memory_bytes,
        new_knowledge_bytes,
        control_bytes,
        continuation_bytes,
        compressed_working_context_bytes,
    ])?;
    let over_quota = total_counted_bytes > quota.limit_bytes;
    let mut usage = MemoryStorageUsage {
        owner_id,
        memory_bytes,
        new_knowledge_bytes,
        control_bytes,
        continuation_bytes,
        compressed_working_context_bytes,
        total_counted_bytes,
        remaining_bytes: quota.limit_bytes.saturating_sub(total_counted_bytes),
        over_quota,
        quota,
        measured_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    usage.integrity_sha256 = digest_storage_usage(&usage)?;
    Ok(usage)
}

fn digest_storage_usage(usage: &MemoryStorageUsage) -> Result<Sha256Digest, MemoryStoreError> {
    Ok(Sha256Digest::hash(
        checked_json(&(
            usage.owner_id,
            usage.memory_bytes,
            usage.new_knowledge_bytes,
            usage.control_bytes,
            usage.continuation_bytes,
            usage.compressed_working_context_bytes,
            usage.total_counted_bytes,
            &usage.quota,
            usage.remaining_bytes,
            usage.over_quota,
            usage.measured_at_ms,
        ))?
        .as_bytes(),
    ))
}

fn enforce_owner_storage_quota(
    connection: &Connection,
    owner_id: OwnerId,
    measured_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let usage = measure_storage_usage(connection, owner_id, measured_at_ms)?;
    ensure_usage_within_limit(usage.total_counted_bytes, usage.quota.limit_bytes)
}

fn ensure_usage_within_limit(usage_bytes: u64, limit_bytes: u64) -> Result<(), MemoryStoreError> {
    if usage_bytes > limit_bytes {
        return Err(MemoryStoreError::StorageQuotaExceeded {
            limit_bytes,
            usage_bytes,
        });
    }
    Ok(())
}

fn ensure_quota_not_below_usage(
    requested_bytes: u64,
    current_usage_bytes: u64,
) -> Result<(), MemoryStoreError> {
    if requested_bytes < current_usage_bytes {
        return Err(MemoryStoreError::StorageQuotaBelowUsage {
            requested_bytes,
            current_usage_bytes,
        });
    }
    Ok(())
}

#[cfg(test)]
mod storage_quota_tests {
    use super::{MemoryStoreError, ensure_quota_not_below_usage, ensure_usage_within_limit};

    #[test]
    fn content_admission_fails_at_the_first_byte_over_the_ceiling() {
        assert!(ensure_usage_within_limit(10, 10).is_ok());
        assert!(matches!(
            ensure_usage_within_limit(11, 10),
            Err(MemoryStoreError::StorageQuotaExceeded {
                limit_bytes: 10,
                usage_bytes: 11
            })
        ));
    }

    #[test]
    fn quota_cannot_be_lowered_below_measured_use() {
        assert!(ensure_quota_not_below_usage(10, 10).is_ok());
        assert!(matches!(
            ensure_quota_not_below_usage(9, 10),
            Err(MemoryStoreError::StorageQuotaBelowUsage {
                requested_bytes: 9,
                current_usage_bytes: 10
            })
        ));
    }
}

impl MemoryStore {
    /// Check the same conversation contract used by creation, without writes.
    /// Composite intake operations use this before retaining recovery intents.
    pub fn validate_conversation_create(create: &ConversationCreate) -> Result<(), MemoryStoreError> {
        validate_conversation_create(create)
    }

    /// Create an immutable conversation and its initial branch atomically.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid scope/time/identities or a database conflict.
    pub fn create_conversation(
        &mut self,
        create: &ConversationCreate,
    ) -> Result<ConversationRecord, MemoryStoreError> {
        validate_conversation_create(create)?;
        let record = ConversationRecord {
            conversation_id: create.conversation_id,
            initial_branch_id: create.initial_branch_id,
            scope: create.scope.clone(),
            temporary: create.temporary,
            contribution_enabled: create.contribution_enabled,
            created_at_ms: create.created_at_ms,
        };
        let already_exists = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM conversations WHERE conversation_id = ?1)",
            [create.conversation_id.to_string()],
            |row| row.get::<_, bool>(0),
        )?;
        if already_exists {
            let stored = load_conversation_record(&self.connection, create.conversation_id)?;
            if stored == record {
                return Ok(stored);
            }
            return Err(MemoryStoreError::StaleRevision);
        }
        let record_json = checked_json(&record)?;
        let digest = Sha256Digest::hash(record_json.as_bytes());
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO conversations(
                conversation_id, initial_branch_id, owner_id, profile_id,
                project_id, temporary, contribution_enabled, created_at_ms,
                record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                create.conversation_id.to_string(),
                create.initial_branch_id.to_string(),
                create.scope.owner_id.to_string(),
                create.scope.profile_id.map(|value| value.to_string()),
                create.scope.project_id.map(|value| value.to_string()),
                bool_to_i64(create.temporary),
                bool_to_i64(create.contribution_enabled),
                create.created_at_ms,
                record_json,
                digest.as_bytes().as_slice(),
            ],
        )?;
        insert_branch(
            &transaction,
            create.initial_branch_id,
            create.conversation_id,
            None,
            None,
            create.created_at_ms,
        )?;
        ensure_memory_controls(
            &transaction,
            create.scope.owner_id,
            None,
            create.created_at_ms,
        )?;
        ensure_memory_controls(
            &transaction,
            create.scope.owner_id,
            create.scope.profile_id,
            create.created_at_ms,
        )?;
        transaction.execute(
            "INSERT INTO curation_states(
                conversation_id, watermark_seq, latest_seq, last_activity_at_ms,
                lease_id, lease_claimed_at_ms, lease_expires_at_ms, lease_through_seq
             ) VALUES (?1, 0, 0, ?2, NULL, NULL, NULL, NULL)",
            params![create.conversation_id.to_string(), create.created_at_ms],
        )?;
        transaction.commit()?;
        Ok(record)
    }

    /// Load and verify one durable conversation scope without reading or
    /// copying its message history. Project-resume attachments use this to
    /// authorize a chat pointer while the original task conversation remains
    /// the execution authority.
    pub fn conversation(
        &self,
        conversation_id: ConversationId,
    ) -> Result<ConversationRecord, MemoryStoreError> {
        load_conversation_record(&self.connection, conversation_id)
    }

    /// Record that untrusted external context entered a conversation.
    ///
    /// The event stores only a source identity and digest. Once recorded, the
    /// conversation is no longer eligible for automatic curation. If a worker
    /// already owns a lease, this transaction releases or expires it before
    /// returning so an in-flight proposal cannot settle after the exposure.
    /// Exact event replay is idempotent; reuse with different bytes fails
    /// closed.
    ///
    /// # Errors
    ///
    /// Rejects malformed or secret-bearing source identities, wrong owner or
    /// branch scope, time rollback, stale event reuse, or corrupt projections.
    pub fn record_external_context_exposure(
        &mut self,
        create: &ExternalContextExposureCreate,
    ) -> Result<ExternalContextExposure, MemoryStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = record_external_context_exposure_in_transaction(&transaction, create)?;
        transaction.commit()?;
        Ok(record)
    }

    /// List integrity-checked external-context exposures for one owner chat.
    ///
    /// # Errors
    ///
    /// Returns not-found rather than revealing a conversation owned by another
    /// owner, and fails closed on malformed or corrupt persisted events.
    pub fn external_context_exposures(
        &self,
        authorizing_owner_id: OwnerId,
        conversation_id: ConversationId,
    ) -> Result<Vec<ExternalContextExposure>, MemoryStoreError> {
        if !authorizing_owner_id.is_v7() || !conversation_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput(
                "external context exposure scope",
            ));
        }
        let conversation = load_conversation_record(&self.connection, conversation_id)?;
        if conversation.scope.owner_id != authorizing_owner_id {
            return Err(MemoryStoreError::NotFound);
        }
        let mut statement = self.connection.prepare(
            "SELECT exposure_id FROM external_context_exposures
             WHERE owner_id = ?1 AND conversation_id = ?2 ORDER BY exposure_seq",
        )?;
        let exposure_ids = statement
            .query_map(
                params![
                    authorizing_owner_id.to_string(),
                    conversation_id.to_string()
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        exposure_ids
            .iter()
            .map(|exposure_id| {
                load_external_context_exposure(&self.connection, parse_event_id(exposure_id)?)?
                    .ok_or(MemoryStoreError::IntegrityMismatch)
            })
            .collect()
    }

    /// Retain exact attachment bytes in the content-addressed evidence store
    /// and atomically bind their immutable manifest to one owner-authored turn.
    ///
    /// UTF-8 attachment content is secret-scanned before admission and remains
    /// explicitly untrusted. Opaque content is retained as metadata-only and
    /// cannot be read through the model-context API. Exact replay is
    /// idempotent; identity reuse with different content or scope fails closed.
    ///
    /// # Errors
    ///
    /// Rejects oversized or malformed payloads, path traversal, suspected
    /// secrets, non-owner/wrong-scope turns, time rollback, corrupt evidence,
    /// or conflicting identity reuse.
    pub fn admit_turn_attachment(
        &mut self,
        evidence: &EvidenceStore,
        draft: &TurnAttachmentDraft,
        payload: &[u8],
    ) -> Result<TurnAttachmentManifest, MemoryStoreError> {
        let content_mode = validate_turn_attachment_draft(draft, payload)?;
        validate_turn_attachment_scope(&self.connection, draft)?;
        let payload_sha256 = Sha256Digest::hash(payload);
        if let Some(existing) = load_turn_attachment(&self.connection, draft.attachment_id)? {
            if turn_attachment_matches_draft(&existing, draft, content_mode, payload_sha256) {
                verify_turn_attachment_evidence(evidence, &existing)?;
                return Ok(existing);
            }
            return Err(MemoryStoreError::StaleRevision);
        }

        let receipt = evidence.put_bytes(payload)?;
        if receipt.sha256 != payload_sha256 || receipt.bytes != draft.declared_bytes {
            return Err(MemoryStoreError::IntegrityMismatch);
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        validate_turn_attachment_scope(&transaction, draft)?;
        if let Some(existing) = load_turn_attachment(&transaction, draft.attachment_id)? {
            if turn_attachment_matches_draft(&existing, draft, content_mode, payload_sha256) {
                transaction.commit()?;
                verify_turn_attachment_evidence(evidence, &existing)?;
                return Ok(existing);
            }
            return Err(MemoryStoreError::StaleRevision);
        }
        if load_external_context_exposure(&transaction, draft.exposure_id)?.is_some() {
            return Err(MemoryStoreError::StaleRevision);
        }

        let prior_curation_event_seq = transaction.query_row(
            "SELECT COALESCE(MAX(event_seq), 0) FROM curation_events
             WHERE conversation_id = ?1",
            [draft.conversation_id.to_string()],
            |row| row.get::<_, i64>(0),
        )?;
        let source_id = format!("attachment:{}:{}", draft.attachment_id, draft.relative_path);
        let mut exposure = ExternalContextExposure {
            exposure_id: draft.exposure_id,
            authorizing_owner_id: draft.authorizing_owner_id,
            conversation_id: draft.conversation_id,
            branch_id: draft.branch_id,
            context_kind: ExternalContextKind::Attachment,
            source_id,
            source_sha256: receipt.sha256,
            observed_at_ms: draft.observed_at_ms,
            recorded_at_ms: draft.recorded_at_ms,
            prior_curation_event_seq: i64_to_u64(
                prior_curation_event_seq,
                "prior curation event seq",
            )?,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        exposure.integrity_sha256 = digest_external_context_exposure(&exposure)?;

        let mut manifest = TurnAttachmentManifest {
            attachment_id: draft.attachment_id,
            exposure_id: draft.exposure_id,
            authorizing_owner_id: draft.authorizing_owner_id,
            conversation_id: draft.conversation_id,
            branch_id: draft.branch_id,
            message_id: draft.message_id,
            original_name: draft.original_name.clone(),
            relative_path: draft.relative_path.clone(),
            media_type: draft.media_type.clone(),
            content_mode,
            object_sha256: receipt.sha256,
            object_bytes: receipt.bytes,
            observed_at_ms: draft.observed_at_ms,
            recorded_at_ms: draft.recorded_at_ms,
            grants_capability: false,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        manifest.integrity_sha256 = digest_turn_attachment(&manifest)?;
        insert_external_context_exposure(&transaction, &exposure)?;
        insert_turn_attachment(&transaction, &manifest)?;
        cancel_exposed_conversation_curation(&transaction, &exposure)?;
        transaction.commit()?;
        Ok(manifest)
    }

    /// List integrity- and evidence-verified attachment manifests for one exact
    /// owner conversation and, optionally, one exact turn.
    ///
    /// # Errors
    ///
    /// Returns not-found on cross-owner access and fails closed on any database
    /// or content-addressed evidence mismatch.
    pub fn turn_attachments(
        &self,
        evidence: &EvidenceStore,
        authorizing_owner_id: OwnerId,
        conversation_id: ConversationId,
        message_id: Option<MessageId>,
    ) -> Result<Vec<TurnAttachmentManifest>, MemoryStoreError> {
        if !authorizing_owner_id.is_v7()
            || !conversation_id.is_v7()
            || message_id.is_some_and(|value| !value.is_v7())
        {
            return Err(MemoryStoreError::InvalidInput("turn attachment scope"));
        }
        let conversation = load_conversation_record(&self.connection, conversation_id)?;
        if conversation.scope.owner_id != authorizing_owner_id {
            return Err(MemoryStoreError::NotFound);
        }
        let sql = if message_id.is_some() {
            "SELECT attachment_id FROM turn_attachments
             WHERE owner_id = ?1 AND conversation_id = ?2 AND message_id = ?3
             ORDER BY relative_path, attachment_id"
        } else {
            "SELECT attachment_id FROM turn_attachments
             WHERE owner_id = ?1 AND conversation_id = ?2 AND ?3 IS NULL
             ORDER BY message_id, relative_path, attachment_id"
        };
        let mut statement = self.connection.prepare(sql)?;
        let attachment_ids = statement
            .query_map(
                params![
                    authorizing_owner_id.to_string(),
                    conversation_id.to_string(),
                    message_id.map(|value| value.to_string())
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        attachment_ids
            .iter()
            .map(|value| {
                let manifest = load_turn_attachment(&self.connection, parse_attachment_id(value)?)?
                    .ok_or(MemoryStoreError::IntegrityMismatch)?;
                verify_turn_attachment_evidence(evidence, &manifest)?;
                Ok(manifest)
            })
            .collect()
    }

    /// Read one verified UTF-8 attachment for bounded model context.
    ///
    /// Returned text is still untrusted data. Metadata-only objects are never
    /// exposed through this method.
    ///
    /// # Errors
    ///
    /// Rejects cross-owner access, metadata-only objects, secret-bearing
    /// content, invalid UTF-8, or evidence drift.
    pub fn read_turn_attachment_text(
        &self,
        evidence: &EvidenceStore,
        authorizing_owner_id: OwnerId,
        attachment_id: AttachmentId,
    ) -> Result<String, MemoryStoreError> {
        if !authorizing_owner_id.is_v7() || !attachment_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("turn attachment identity"));
        }
        let manifest = load_turn_attachment(&self.connection, attachment_id)?
            .ok_or(MemoryStoreError::NotFound)?;
        if manifest.authorizing_owner_id != authorizing_owner_id {
            return Err(MemoryStoreError::NotFound);
        }
        if manifest.content_mode != TurnAttachmentContentMode::UntrustedUtf8 {
            return Err(MemoryStoreError::AttachmentMetadataOnly);
        }
        let bytes = evidence.read_verified(
            manifest.object_sha256,
            manifest.object_bytes,
            MAX_TURN_ATTACHMENT_BYTES,
        )?;
        let text = String::from_utf8(bytes).map_err(|_| MemoryStoreError::IntegrityMismatch)?;
        reject_secret(&text)?;
        Ok(text)
    }

    /// Load the persisted recall and proposal switches for one owner/profile.
    ///
    /// # Errors
    ///
    /// Returns not-found for an uninitialized owner/profile and fails closed on
    /// malformed identities, projections, or integrity digests.
    pub fn memory_controls(
        &self,
        owner_id: OwnerId,
        profile_id: Option<ProfileId>,
    ) -> Result<MemoryControls, MemoryStoreError> {
        validate_control_scope(owner_id, profile_id)?;
        load_memory_controls(&self.connection, owner_id, profile_id)
    }

    /// Compare-and-swap the independent recall and proposal switches.
    ///
    /// # Errors
    ///
    /// Rejects malformed input, time rollback, stale state, or an integrity
    /// mismatch. The projection and append-only event commit atomically.
    pub fn update_memory_controls(
        &mut self,
        update: &MemoryControlsUpdate,
    ) -> Result<MemoryControls, MemoryStoreError> {
        validate_controls_update(update)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = load_memory_controls(&transaction, update.owner_id, update.profile_id)?;
        if current.version != update.expected_version
            || current.integrity_sha256 != update.expected_integrity_sha256
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        if update.occurred_at_ms < current.updated_at_ms {
            return Err(MemoryStoreError::InvalidInput("memory controls time"));
        }
        let mut next = MemoryControls {
            owner_id: update.owner_id,
            profile_id: update.profile_id,
            version: current
                .version
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidInput("memory controls version"))?,
            recall_enabled: update.recall_enabled,
            proposals_enabled: update.proposals_enabled,
            updated_at_ms: update.occurred_at_ms,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        next.integrity_sha256 = digest_memory_controls(&next)?;
        let record_json = checked_json(&next)?;
        let key = memory_control_key(next.owner_id, next.profile_id)?;
        let changed = transaction.execute(
            "UPDATE memory_controls
             SET version = ?1, recall_enabled = ?2, proposals_enabled = ?3,
                 updated_at_ms = ?4, record_json = ?5, integrity_sha256 = ?6
             WHERE control_key = ?7 AND version = ?8 AND integrity_sha256 = ?9",
            params![
                u64_to_i64(next.version)?,
                bool_to_i64(next.recall_enabled),
                bool_to_i64(next.proposals_enabled),
                next.updated_at_ms,
                record_json,
                next.integrity_sha256.as_bytes().as_slice(),
                key,
                u64_to_i64(current.version)?,
                current.integrity_sha256.as_bytes().as_slice()
            ],
        )?;
        if changed != 1 {
            return Err(MemoryStoreError::StaleRevision);
        }
        append_memory_control_event(
            &transaction,
            update.event_id,
            &next,
            "updated",
            update.occurred_at_ms,
        )?;
        transaction.commit()?;
        Ok(next)
    }

    /// Claim one bounded, idle conversation batch for off-answer-path curation.
    ///
    /// Retrying the exact lease/event pair returns the same active batch. A
    /// different event for an existing lease, or reuse of a settled/expired
    /// lease identity, fails closed.
    ///
    /// # Errors
    ///
    /// Rejects invalid policy, identity, time, corrupt state, and stale reuse.
    pub fn claim_curation(
        &mut self,
        lease_id: CurationLeaseId,
        event_id: EventId,
        now_ms: i64,
        policy: CurationPolicy,
    ) -> Result<Option<CurationLease>, MemoryStoreError> {
        self.claim_curation_inner(
            lease_id,
            event_id,
            now_ms,
            policy,
            None,
            CurationSourceSelection::AllMessages,
        )
    }

    /// Claim idle curation only within the exact authenticated conversation.
    /// Scope filtering precedes candidate limits and lease expiry. The existing
    /// conversation-wide message watermark remains unchanged across branches.
    ///
    /// # Errors
    ///
    /// Rejects missing or mismatched scope, cross-conversation lease replay,
    /// invalid policy or identity, stale state, and corrupt retained records.
    pub fn claim_conversation_curation(
        &mut self,
        scope: &ContextScope,
        lease_id: CurationLeaseId,
        event_id: EventId,
        now_ms: i64,
        policy: CurationPolicy,
    ) -> Result<Option<CurationLease>, MemoryStoreError> {
        if scope.conversation_id.is_none_or(|id| !id.is_v7()) {
            return Err(MemoryStoreError::InvalidInput(
                "curation conversation scope",
            ));
        }
        self.claim_curation_inner(
            lease_id,
            event_id,
            now_ms,
            policy,
            Some(scope),
            CurationSourceSelection::AllMessages,
        )
    }

    /// Claim a bounded batch of authentic owner messages after owner inactivity.
    /// Background activity does not reset that interval or consume batch slots.
    /// The conversation-wide watermark covers every owner source in the range,
    /// including all branches; raw assistant and tool history stays unchanged.
    /// Exact active replay preserves the original claim's selection mode.
    ///
    /// # Errors
    /// Rejects invalid or foreign scope, invalid policy or identity, stale
    /// identity reuse, and inconsistent source or event evidence.
    pub fn claim_conversation_owner_curation(
        &mut self,
        scope: &ContextScope,
        lease_id: CurationLeaseId,
        event_id: EventId,
        now_ms: i64,
        policy: CurationPolicy,
    ) -> Result<Option<CurationLease>, MemoryStoreError> {
        if scope.conversation_id.is_none_or(|id| !id.is_v7()) {
            return Err(MemoryStoreError::InvalidInput(
                "curation conversation scope",
            ));
        }
        self.claim_curation_inner(
            lease_id,
            event_id,
            now_ms,
            policy,
            Some(scope),
            CurationSourceSelection::OwnerMessages,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn claim_curation_inner(
        &mut self,
        lease_id: CurationLeaseId,
        event_id: EventId,
        now_ms: i64,
        policy: CurationPolicy,
        scope: Option<&ContextScope>,
        source_selection: CurationSourceSelection,
    ) -> Result<Option<CurationLease>, MemoryStoreError> {
        validate_curation_request(lease_id, event_id, now_ms, policy)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let conversation_id = scope.and_then(|scope| scope.conversation_id);
        if let Some(scope) = scope {
            ensure_conversation_scope(
                &transaction,
                conversation_id.ok_or(MemoryStoreError::InvalidInput(
                    "curation conversation scope",
                ))?,
                scope,
            )?;
        }

        if let Some(lease) = load_active_curation_lease(&transaction, lease_id)? {
            if scope.is_some_and(|scope| scope != &lease.scope) {
                return Err(MemoryStoreError::StaleRevision);
            }
            if now_ms < lease.claimed_at_ms {
                return Err(MemoryStoreError::InvalidInput("curation lease time"));
            }
            if lease.expires_at_ms <= now_ms {
                expire_scoped_curation_leases(&transaction, now_ms, conversation_id)?;
            } else if curation_event_matches(&transaction, event_id, lease_id, "claimed")? {
                transaction.commit()?;
                return Ok(Some(lease));
            } else {
                return Err(MemoryStoreError::StaleRevision);
            }
        } else {
            expire_scoped_curation_leases(&transaction, now_ms, conversation_id)?;
        }
        if curation_identity_was_used(&transaction, lease_id, event_id)? {
            return Err(MemoryStoreError::StaleRevision);
        }

        let idle_interval_ms = i64::try_from(policy.idle_interval_ms)
            .map_err(|_| MemoryStoreError::InvalidInput("curation policy"))?;
        let idle_before_ms = now_ms.checked_sub(idle_interval_ms);
        let Some(idle_before_ms) = idle_before_ms else {
            transaction.commit()?;
            return Ok(None);
        };
        let candidates = eligible_curation_candidates(
            &transaction,
            idle_before_ms,
            policy.minimum_owner_messages,
            conversation_id,
            source_selection,
        )?;
        for candidate in candidates {
            if let Some(lease) = try_claim_curation_candidate(
                &transaction,
                &candidate,
                lease_id,
                event_id,
                now_ms,
                policy,
                source_selection,
            )? {
                transaction.commit()?;
                return Ok(Some(lease));
            }
        }
        transaction.commit()?;
        Ok(None)
    }

    /// Release one active curation lease without advancing its watermark.
    ///
    /// # Errors
    ///
    /// The exact event is idempotent. Wrong or expired lease/event pairs fail
    /// as stale so retry cannot silently settle a different batch.
    pub fn release_curation(
        &mut self,
        lease_id: CurationLeaseId,
        event_id: EventId,
        now_ms: i64,
    ) -> Result<(), MemoryStoreError> {
        if !lease_id.is_v7() || !event_id.is_v7() || now_ms < 0 {
            return Err(MemoryStoreError::InvalidInput("curation release"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        expire_curation_leases(&transaction, now_ms)?;
        let Some(lease) = load_active_curation_lease(&transaction, lease_id)? else {
            if curation_event_matches(&transaction, event_id, lease_id, "released")? {
                transaction.commit()?;
                return Ok(());
            }
            return Err(MemoryStoreError::StaleRevision);
        };
        if now_ms < lease.claimed_at_ms {
            return Err(MemoryStoreError::InvalidInput("curation lease time"));
        }
        append_curation_event(&transaction, event_id, &lease, "released", now_ms)?;
        clear_curation_lease(&transaction, &lease)?;
        transaction.commit()?;
        Ok(())
    }

    /// Atomically retain validated topic operations and advance one lease watermark.
    ///
    /// The controller binds scope/applicability and exact source messages. A
    /// committed retry with the same lease, event, proposals, and applicability
    /// returns the retained topics; any mismatch fails stale.
    ///
    /// # Errors
    ///
    /// Rejects expired/stale leases, malformed proposals, wrong sources or
    /// relations, scope escalation, secrets, and conflicting topic state.
    pub fn settle_curation(
        &mut self,
        lease_id: CurationLeaseId,
        event_id: EventId,
        proposals: &[CurationProposal],
        applicability: &ClaimApplicability,
        now_ms: i64,
        policy: CurationPolicy,
    ) -> Result<Vec<MemoryTopic>, MemoryStoreError> {
        validate_curation_request(lease_id, event_id, now_ms, policy)?;
        let settlement_sha256 = curation_settlement_digest(proposals, applicability, policy)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(lease) = load_active_curation_lease(&transaction, lease_id)? else {
            return load_committed_curation_settlement(
                &transaction,
                lease_id,
                event_id,
                settlement_sha256,
            );
        };
        if now_ms < lease.claimed_at_ms {
            return Err(MemoryStoreError::InvalidInput("curation lease time"));
        }
        if now_ms >= lease.expires_at_ms {
            expire_curation_leases(&transaction, now_ms)?;
            return Err(MemoryStoreError::StaleRevision);
        }
        if !load_memory_controls(&transaction, lease.scope.owner_id, lease.scope.profile_id)?
            .proposals_enabled
        {
            return Err(MemoryStoreError::ContributionDisabled);
        }
        validate_claim_applicability(&lease.scope, applicability)?;
        if applicability.task_id.is_some() {
            return Err(MemoryStoreError::InvalidInput("curation task binding"));
        }
        let applied = apply_curation_proposals(
            &transaction,
            &lease,
            proposals,
            applicability,
            now_ms,
            policy,
        )?;
        let topic_ids = applied
            .iter()
            .map(|operation| operation.topic.topic_id)
            .collect::<Vec<_>>();
        append_curation_settlement_event(
            &transaction,
            event_id,
            &lease,
            settlement_sha256,
            &topic_ids,
            now_ms,
        )?;
        insert_topic_observations(&transaction, event_id, &lease, &applied, now_ms)?;
        settle_curation_watermark(&transaction, &lease)?;
        if !applied.is_empty() {
            enforce_owner_storage_quota(&transaction, lease.scope.owner_id, now_ms)?;
        }
        transaction.commit()?;
        Ok(applied
            .into_iter()
            .map(|operation| operation.topic)
            .collect())
    }

    /// Load and integrity-check one stable topic projection.
    ///
    /// # Errors
    ///
    /// Returns not-found or fails closed for malformed topic or memory links.
    pub fn current_topic(&self, topic_id: MemoryTopicId) -> Result<MemoryTopic, MemoryStoreError> {
        if !topic_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("memory topic identity"));
        }
        load_memory_topic(&self.connection, topic_id)
    }

    /// Resolve one exact pending topic value under owner authority.
    ///
    /// Accepting the pending value atomically promotes it and supersedes the
    /// current value. Retaining the current value rejects the pending value and
    /// restores a disputed current value as owner-approved. Every identity,
    /// revision, digest, and topic projection is compare-and-swap bound.
    ///
    /// # Errors
    ///
    /// Rejects malformed authority, missing pending state, stale topic or
    /// memory references, invalid lifecycle transitions, and database errors.
    pub fn review_memory_topic(
        &mut self,
        review: &MemoryTopicReview,
    ) -> Result<MemoryTopic, MemoryStoreError> {
        validate_memory_topic_review(review)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut topic = load_memory_topic(&transaction, review.topic_id)?;
        let before = topic.clone();
        if topic.integrity_sha256 != review.expected_topic_integrity_sha256
            || topic.current_memory != review.expected_current
            || topic.pending_memory != Some(review.expected_pending)
            || topic.scope.owner_id != review.authorizing_owner_id
            || topic.lifecycle != MemoryLifecycle::Current
            || review.occurred_at_ms < topic.last_reinforced_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        match review.decision {
            MemoryTopicReviewDecision::AcceptPending => {
                accept_pending_topic_memory(&transaction, &mut topic, review)?;
            }
            MemoryTopicReviewDecision::RetainCurrent => {
                retain_current_topic_memory(&transaction, &mut topic, review)?;
            }
        }
        topic.integrity_sha256 = digest_memory_topic(&topic)?;
        write_memory_topic(
            &transaction,
            &topic,
            Some(review.expected_topic_integrity_sha256),
        )?;
        append_topic_review_event(&transaction, review, &before, &topic)?;
        transaction.commit()?;
        Ok(topic)
    }

    /// Create an auditable branch rooted at an existing message.
    ///
    /// # Errors
    ///
    /// Fails if the parent branch/message is absent, belongs to another
    /// conversation, or the input is invalid.
    pub fn fork_branch(
        &mut self,
        conversation_id: ConversationId,
        new_branch_id: BranchId,
        parent_branch_id: BranchId,
        forked_from_message_id: MessageId,
        created_at_ms: i64,
    ) -> Result<BranchRecord, MemoryStoreError> {
        if !conversation_id.is_v7()
            || !new_branch_id.is_v7()
            || !parent_branch_id.is_v7()
            || !forked_from_message_id.is_v7()
            || created_at_ms < 0
            || new_branch_id == parent_branch_id
        {
            return Err(MemoryStoreError::InvalidInput("branch"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parent = load_branch_record(&transaction, parent_branch_id)?;
        if parent.conversation_id != conversation_id {
            return Err(MemoryStoreError::NotFound);
        }
        let valid_parent: bool = transaction.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM messages m
                JOIN branches b ON b.branch_id = m.branch_id
                WHERE m.message_id = ?1 AND m.conversation_id = ?2
                  AND b.branch_id = ?3 AND b.conversation_id = ?2
             )",
            params![
                forked_from_message_id.to_string(),
                conversation_id.to_string(),
                parent_branch_id.to_string()
            ],
            |row| row.get(0),
        )?;
        if !valid_parent {
            return Err(MemoryStoreError::NotFound);
        }
        let record = insert_branch(
            &transaction,
            new_branch_id,
            conversation_id,
            Some(parent_branch_id),
            Some(forked_from_message_id),
            created_at_ms,
        )?;
        transaction.commit()?;
        Ok(record)
    }

    /// Append a non-owner or already-routed immutable message.
    ///
    /// # Errors
    ///
    /// Fails for invalid lineage, scope, content, identity, or timestamp.
    pub fn append_message(
        &mut self,
        message: &NewMessage,
    ) -> Result<MessageRecord, MemoryStoreError> {
        validate_message(message)?;
        if message.role == MessageRole::Owner {
            return Err(MemoryStoreError::InvalidInput(
                "owner messages require atomic inbox and time admission",
            ));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = insert_message(&transaction, message)?;
        transaction.commit()?;
        Ok(record)
    }

    /// Append an owner message, trusted time context, and durable inbox entry
    /// in one transaction.
    ///
    /// # Errors
    ///
    /// Fails for a non-owner message, invalid lineage/input, or database conflict.
    pub fn enqueue_owner_message(
        &mut self,
        message: &NewMessage,
        inbox_entry_id: local_ai_core::InboxEntryId,
        owner_iana_zone: &str,
        session_started_at_ms: i64,
    ) -> Result<(MessageRecord, InboxEntry, TimeContext), MemoryStoreError> {
        validate_message(message)?;
        if message.role != MessageRole::Owner || !inbox_entry_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("owner inbox message"));
        }
        let existing_message = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE message_id = ?1)",
            [message.message_id.to_string()],
            |row| row.get::<_, bool>(0),
        )?;
        let existing_inbox = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM inbox WHERE inbox_entry_id = ?1)",
            [inbox_entry_id.to_string()],
            |row| row.get::<_, bool>(0),
        )?;
        if existing_message || existing_inbox {
            if !existing_message || !existing_inbox {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let stored_message = load_message(&self.connection, message.message_id)?;
            let stored_inbox = load_inbox_entry(&self.connection, inbox_entry_id)?;
            let stored_time = self.time_context(message.message_id)?;
            if stored_message.message_id != message.message_id
                || stored_message.conversation_id != message.conversation_id
                || stored_message.branch_id != message.branch_id
                || stored_message.role != message.role
                || stored_message.content != message.content
                || stored_message.occurred_at_ms != message.occurred_at_ms
                || stored_message.parent_message_id != message.parent_message_id
                || stored_message.retry_of_message_id != message.retry_of_message_id
                || stored_message.edit_of_message_id != message.edit_of_message_id
                || stored_inbox.inbox_entry_id != inbox_entry_id
                || stored_inbox.source_message_id != message.message_id
                || stored_inbox.conversation_id != message.conversation_id
                || stored_inbox.branch_id != message.branch_id
                || stored_inbox.enqueued_at_ms != message.occurred_at_ms
                || stored_time.observed_utc_ms != message.occurred_at_ms
                || stored_time.owner_iana_zone != owner_iana_zone
                || stored_time.session_started_at_ms != session_started_at_ms
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok((stored_message, stored_inbox, stored_time));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous_owner_interaction_at_ms = transaction
            .query_row(
                "SELECT occurred_at_ms FROM messages
                 WHERE conversation_id = ?1 AND role = 'owner'
                 ORDER BY seq DESC LIMIT 1",
                [message.conversation_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        let time_context = build_time_context(&TimeContextInput {
            observed_utc_ms: message.occurred_at_ms,
            owner_iana_zone: owner_iana_zone.into(),
            session_started_at_ms,
            previous_owner_interaction_at_ms,
        })
        .map_err(|_| MemoryStoreError::InvalidInput("owner time context"))?;
        let record = insert_message(&transaction, message)?;
        insert_time_context(&transaction, message.message_id, &time_context)?;
        let mut entry = InboxEntry {
            inbox_entry_id,
            source_message_id: message.message_id,
            conversation_id: message.conversation_id,
            branch_id: message.branch_id,
            enqueued_at_ms: message.occurred_at_ms,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        entry.integrity_sha256 = digest_inbox_entry(&entry)?;
        let entry_json = checked_json(&entry)?;
        transaction.execute(
            "INSERT INTO inbox(
                inbox_entry_id, source_message_id, conversation_id,
                branch_id, enqueued_at_ms, record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.inbox_entry_id.to_string(),
                entry.source_message_id.to_string(),
                entry.conversation_id.to_string(),
                entry.branch_id.to_string(),
                entry.enqueued_at_ms,
                entry_json,
                entry.integrity_sha256.as_bytes().as_slice()
            ],
        )?;
        transaction.commit()?;
        Ok((record, entry, time_context))
    }

    /// Load and integrity-check the immutable trusted time context for one
    /// retained owner message.
    ///
    /// # Errors
    ///
    /// Returns an error when the message has no time context, stored JSON is
    /// malformed, or its digest does not match.
    pub fn time_context(&self, message_id: MessageId) -> Result<TimeContext, MemoryStoreError> {
        if !message_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("time context message"));
        }
        let stored: StoredTimeContextProjection = self
            .connection
            .query_row(
                "SELECT observed_utc_ms, owner_local_civil, owner_iana_zone,
                        owner_utc_offset_seconds, session_started_at_ms,
                        previous_owner_interaction_at_ms, previous_owner_gap,
                        record_json, integrity_sha256
                 FROM time_contexts WHERE message_id = ?1",
                [message_id.to_string()],
                |row| {
                    Ok(StoredTimeContextProjection {
                        observed_utc_ms: row.get(0)?,
                        owner_local_civil: row.get(1)?,
                        owner_iana_zone: row.get(2)?,
                        owner_utc_offset_seconds: row.get(3)?,
                        session_started_at_ms: row.get(4)?,
                        previous_owner_interaction_at_ms: row.get(5)?,
                        previous_owner_gap: row.get(6)?,
                        record_json: row.get(7)?,
                        integrity_sha256: row.get(8)?,
                    })
                },
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        let digest = decode_digest(&stored.integrity_sha256)?;
        if Sha256Digest::hash(stored.record_json.as_bytes()) != digest {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let context: TimeContext = serde_json::from_str(&stored.record_json)?;
        verify_time_context_shape(&context)?;
        if !stored.matches(&context) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        Ok(context)
    }

    /// Commit the one typed disposition for a durable inbox entry.
    ///
    /// # Errors
    ///
    /// Fails for invalid disposition shape, an unknown inbox entry, or a
    /// competing disposition already committed for that entry.
    pub fn commit_disposition(
        &mut self,
        disposition: &Disposition,
        scope: &ContextScope,
    ) -> Result<Sha256Digest, MemoryStoreError> {
        validate_disposition(disposition)?;
        validate_query_scope(scope)?;
        let conversation_id = scope
            .conversation_id
            .ok_or(MemoryStoreError::InvalidInput("disposition scope"))?;
        let record_json = checked_json(disposition)?;
        let digest = Sha256Digest::hash(record_json.as_bytes());
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_conversation_scope(&transaction, conversation_id, scope)?;
        let inbox_enqueued_at_ms: Option<i64> = transaction
            .query_row(
                "SELECT enqueued_at_ms FROM inbox
                 WHERE inbox_entry_id = ?1 AND conversation_id = ?2",
                params![
                    disposition.inbox_entry_id.to_string(),
                    conversation_id.to_string()
                ],
                |row| row.get(0),
            )
            .optional()?;
        let inbox_enqueued_at_ms = inbox_enqueued_at_ms.ok_or(MemoryStoreError::NotFound)?;
        if disposition.occurred_at_ms < inbox_enqueued_at_ms {
            return Err(MemoryStoreError::InvalidInput("disposition time"));
        }
        transaction.execute(
            "INSERT INTO dispositions(
                disposition_id, inbox_entry_id, kind, goal_id, plan_id,
                plan_revision, occurred_at_ms, record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                disposition.disposition_id.to_string(),
                disposition.inbox_entry_id.to_string(),
                encode_disposition(disposition.kind),
                disposition.goal_id.map(|value| value.to_string()),
                disposition.plan_id.map(|value| value.to_string()),
                disposition.plan_revision.map(u64_to_i64).transpose()?,
                disposition.occurred_at_ms,
                record_json,
                digest.as_bytes().as_slice()
            ],
        )?;
        transaction.commit()?;
        Ok(digest)
    }

    /// Read a bounded chronological page including ancestors up to exact fork cutoffs.
    ///
    /// # Errors
    ///
    /// Fails for invalid bounds, unknown scope, malformed stored values, or a
    /// content digest mismatch.
    pub fn visible_message_page(
        &self,
        conversation_id: ConversationId,
        branch_id: BranchId,
        after_seq: Option<u64>,
        limit: u32,
    ) -> Result<MessagePage, MemoryStoreError> {
        if !conversation_id.is_v7() || !branch_id.is_v7() || limit == 0 || limit > 500 {
            return Err(MemoryStoreError::InvalidInput("visible message page"));
        }
        let after = u64_to_i64(after_seq.unwrap_or(0))?;
        let fetch_limit = i64::from(limit) + 1;
        let maximum = usize::try_from(fetch_limit)
            .map_err(|_| MemoryStoreError::InvalidInput("visible message page"))?;
        let cutoffs = visible_branch_cutoffs(
            &self.connection,
            conversation_id,
            branch_id,
            u64::try_from(i64::MAX)
                .map_err(|_| MemoryStoreError::InvalidInput("sequence ceiling"))?,
        )?;
        // Each branch query and the merged frontier retain at most limit + 1
        // records. Inherited history uses the same fork cutoffs as publication.
        let mut frontier = BTreeMap::new();
        for (visible_branch, cutoff) in cutoffs {
            let mut statement = self.connection.prepare(
                "SELECT seq, message_id, conversation_id, branch_id, role, content,
                        occurred_at_ms, parent_message_id, retry_of_message_id,
                        edit_of_message_id, integrity_sha256
                 FROM messages
                 WHERE conversation_id = ?1 AND branch_id = ?2 AND seq <= ?3 AND seq > ?4
                 ORDER BY seq LIMIT ?5",
            )?;
            let rows = statement.query_map(
                params![
                    conversation_id.to_string(),
                    visible_branch.to_string(),
                    u64_to_i64(cutoff)?,
                    after,
                    fetch_limit,
                ],
                message_from_row,
            )?;
            for message in rows {
                let message = message?;
                verify_message(&message)?;
                if frontier.insert(message.seq, message).is_some() {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                if frontier.len() > maximum {
                    frontier.pop_last();
                }
            }
        }
        let mut messages = frontier.into_values().collect::<Vec<_>>();
        let next_after_seq = if messages.len() == maximum {
            messages.pop();
            messages.last().map(|message| message.seq)
        } else {
            None
        };
        Ok(MessagePage {
            messages,
            next_after_seq,
        })
    }

    /// Read one bounded page from an exact conversation branch.
    ///
    /// # Errors
    ///
    /// Fails for invalid bounds, unknown scope, malformed stored values, or a
    /// content digest mismatch.
    pub fn message_page(
        &self,
        conversation_id: ConversationId,
        branch_id: BranchId,
        after_seq: Option<u64>,
        limit: u32,
    ) -> Result<MessagePage, MemoryStoreError> {
        if !conversation_id.is_v7() || !branch_id.is_v7() || limit == 0 || limit > 500 {
            return Err(MemoryStoreError::InvalidInput("message page"));
        }
        let branch_exists: bool = self.connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM branches
                WHERE conversation_id = ?1 AND branch_id = ?2
             )",
            params![conversation_id.to_string(), branch_id.to_string()],
            |row| row.get(0),
        )?;
        if !branch_exists {
            return Err(MemoryStoreError::NotFound);
        }
        let after_seq = after_seq.map(u64_to_i64).transpose()?.unwrap_or(0);
        let fetch_limit = i64::from(limit) + 1;
        let mut statement = self.connection.prepare(
            "SELECT seq, message_id, conversation_id, branch_id, role, content,
                    occurred_at_ms, parent_message_id, retry_of_message_id,
                    edit_of_message_id, integrity_sha256
             FROM messages
             WHERE conversation_id = ?1 AND branch_id = ?2 AND seq > ?3
             ORDER BY seq LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![
                conversation_id.to_string(),
                branch_id.to_string(),
                after_seq,
                fetch_limit
            ],
            message_from_row,
        )?;
        let mut messages = rows.collect::<Result<Vec<_>, _>>()?;
        for message in &messages {
            verify_message(message)?;
        }
        let next_after_seq = if messages.len() > usize::try_from(limit).unwrap_or(usize::MAX) {
            messages.pop();
            messages.last().map(|message| message.seq)
        } else {
            None
        };
        Ok(MessagePage {
            messages,
            next_after_seq,
        })
    }

    /// Load and integrity-check one immutable conversation message by its
    /// controller identity.
    ///
    /// # Errors
    ///
    /// Fails for an invalid or unknown identity, malformed stored values, or
    /// a content digest mismatch.
    pub fn message(&self, message_id: MessageId) -> Result<MessageRecord, MemoryStoreError> {
        if !message_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("message ID"));
        }
        let message = self
            .connection
            .query_row(
                "SELECT seq, message_id, conversation_id, branch_id, role, content,
                        occurred_at_ms, parent_message_id, retry_of_message_id,
                        edit_of_message_id, integrity_sha256
                 FROM messages WHERE message_id = ?1",
                [message_id.to_string()],
                message_from_row,
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        verify_message(&message)?;
        Ok(message)
    }

    /// Load and integrity-check the current tail of one conversation branch.
    ///
    /// # Errors
    ///
    /// Fails for invalid identities, an unknown or empty branch, malformed
    /// stored values, or a content digest mismatch.
    pub fn latest_message(
        &self,
        conversation_id: ConversationId,
        branch_id: BranchId,
    ) -> Result<MessageRecord, MemoryStoreError> {
        if !conversation_id.is_v7() || !branch_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("message branch"));
        }
        let message = self
            .connection
            .query_row(
                "SELECT seq, message_id, conversation_id, branch_id, role, content,
                        occurred_at_ms, parent_message_id, retry_of_message_id,
                        edit_of_message_id, integrity_sha256
                 FROM messages
                 WHERE conversation_id = ?1 AND branch_id = ?2
                 ORDER BY seq DESC LIMIT 1",
                params![conversation_id.to_string(), branch_id.to_string()],
                message_from_row,
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        verify_message(&message)?;
        Ok(message)
    }

    /// Load and integrity-check the latest owner-authored message in one
    /// conversation, independent of branch.
    ///
    /// # Errors
    ///
    /// Fails for an invalid or unknown conversation, a conversation without
    /// an owner message, malformed stored values, or a content digest mismatch.
    pub fn latest_owner_message(
        &self,
        conversation_id: ConversationId,
    ) -> Result<MessageRecord, MemoryStoreError> {
        if !conversation_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("conversation identity"));
        }
        let message = self
            .connection
            .query_row(
                "SELECT seq, message_id, conversation_id, branch_id, role, content,
                        occurred_at_ms, parent_message_id, retry_of_message_id,
                        edit_of_message_id, integrity_sha256
                 FROM messages
                 WHERE conversation_id = ?1 AND role = 'owner'
                 ORDER BY seq DESC LIMIT 1",
                [conversation_id.to_string()],
                message_from_row,
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        verify_message(&message)?;
        Ok(message)
    }

    /// Return a bounded, durable FIFO view of owner prompts that do not yet
    /// have a committed disposition.
    ///
    /// # Errors
    ///
    /// Fails for a non-conversation scope, unknown/mismatched conversation,
    /// invalid bounds, malformed identities, or database errors.
    pub fn pending_inbox(
        &self,
        scope: &ContextScope,
        limit: u32,
    ) -> Result<Vec<InboxEntry>, MemoryStoreError> {
        validate_query_scope(scope)?;
        let conversation_id = scope
            .conversation_id
            .ok_or(MemoryStoreError::InvalidInput("inbox scope"))?;
        if limit == 0 || limit > 500 {
            return Err(MemoryStoreError::InvalidInput("inbox limit"));
        }
        ensure_conversation_scope(&self.connection, conversation_id, scope)?;
        let mut statement = self.connection.prepare(
            "SELECT i.record_json, i.integrity_sha256
             FROM inbox i
             JOIN messages m ON m.message_id = i.source_message_id
             LEFT JOIN dispositions d ON d.inbox_entry_id = i.inbox_entry_id
             WHERE i.conversation_id = ?1 AND d.inbox_entry_id IS NULL
             ORDER BY m.seq LIMIT ?2",
        )?;
        let rows = statement.query_map(
            params![conversation_id.to_string(), i64::from(limit)],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )?;
        let stored = rows.collect::<Result<Vec<_>, _>>()?;
        let mut entries = Vec::with_capacity(stored.len());
        for (record_json, digest) in stored {
            let entry = decode_inbox_entry(&record_json, &digest)?;
            if entry.conversation_id != conversation_id {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            verify_inbox_projection(&self.connection, &entry)?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Read a bounded FIFO page of owner prompts explicitly retained for later
    /// work in one exact conversation scope.
    ///
    /// Each returned item is reconstructed from and integrity-checked against
    /// its immutable message, inbox entry, and committed disposition. A
    /// `retain_later` disposition is a backlog classification only; it does not
    /// authorize durable memory formation.
    ///
    /// # Errors
    ///
    /// Fails for invalid bounds, an unknown or mismatched conversation scope,
    /// malformed stored identities, inconsistent relationships, or any content
    /// or projection digest mismatch.
    pub fn later_work(
        &self,
        scope: &ContextScope,
        after_seq: Option<u64>,
        limit: u32,
    ) -> Result<LaterWorkPage, MemoryStoreError> {
        validate_query_scope(scope)?;
        let conversation_id = scope
            .conversation_id
            .ok_or(MemoryStoreError::InvalidInput("later-work scope"))?;
        if limit == 0 || limit > 500 {
            return Err(MemoryStoreError::InvalidInput("later-work limit"));
        }
        ensure_conversation_scope(&self.connection, conversation_id, scope)?;
        let after_seq = after_seq.map(u64_to_i64).transpose()?.unwrap_or(0);
        let fetch_limit = i64::from(limit) + 1;
        let stored = {
            let mut statement = self.connection.prepare(
                "SELECT m.seq, m.message_id, i.inbox_entry_id, d.disposition_id
                 FROM inbox i
                 JOIN messages m ON m.message_id = i.source_message_id
                 JOIN dispositions d ON d.inbox_entry_id = i.inbox_entry_id
                 WHERE i.conversation_id = ?1 AND d.kind = 'retain_later'
                   AND m.seq > ?2
                 ORDER BY m.seq LIMIT ?3",
            )?;
            let rows = statement.query_map(
                params![conversation_id.to_string(), after_seq, fetch_limit],
                |row| {
                    Ok((
                        i64_to_u64(row.get(0)?, "later-work message seq")?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut items = Vec::with_capacity(stored.len());
        for (seq, message_id, inbox_entry_id, disposition_id) in stored {
            let message = load_message(&self.connection, parse_message_id(&message_id)?)?;
            let inbox_entry =
                load_inbox_entry(&self.connection, parse_inbox_entry_id(&inbox_entry_id)?)?;
            let disposition =
                load_disposition(&self.connection, parse_disposition_id(&disposition_id)?)?;
            if message.seq != seq
                || message.role != MessageRole::Owner
                || message.conversation_id != conversation_id
                || inbox_entry.source_message_id != message.message_id
                || inbox_entry.conversation_id != conversation_id
                || inbox_entry.branch_id != message.branch_id
                || inbox_entry.enqueued_at_ms != message.occurred_at_ms
                || disposition.inbox_entry_id != inbox_entry.inbox_entry_id
                || disposition.kind != DispositionKind::RetainLater
                || disposition.occurred_at_ms < inbox_entry.enqueued_at_ms
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            items.push(LaterWorkItem {
                source_message: message,
                inbox_entry,
                disposition,
            });
        }

        let next_after_seq = if items.len() > usize::try_from(limit).unwrap_or(usize::MAX) {
            items.pop();
            items.last().map(|item| item.source_message.seq)
        } else {
            None
        };
        Ok(LaterWorkPage {
            items,
            next_after_seq,
        })
    }

    /// Load the integrity-checked disposition for one inbox entry in an exact
    /// authorized conversation scope.
    ///
    /// # Errors
    ///
    /// Returns not-found for an unknown inbox entry, or a scope, integrity,
    /// serialization, or database error.
    pub fn disposition_for(
        &self,
        inbox_entry_id: local_ai_core::InboxEntryId,
        scope: &ContextScope,
    ) -> Result<Option<Disposition>, MemoryStoreError> {
        validate_query_scope(scope)?;
        if !inbox_entry_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("inbox identity"));
        }
        let conversation_id = scope
            .conversation_id
            .ok_or(MemoryStoreError::InvalidInput("inbox scope"))?;
        ensure_conversation_scope(&self.connection, conversation_id, scope)?;
        let exists: bool = self.connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM inbox
                WHERE inbox_entry_id = ?1 AND conversation_id = ?2
             )",
            params![inbox_entry_id.to_string(), conversation_id.to_string()],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(MemoryStoreError::NotFound);
        }
        let disposition_id: Option<String> = self
            .connection
            .query_row(
                "SELECT disposition_id
                 FROM dispositions WHERE inbox_entry_id = ?1",
                [inbox_entry_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(disposition_id) = disposition_id else {
            return Ok(None);
        };
        let disposition =
            load_disposition(&self.connection, parse_disposition_id(&disposition_id)?)?;
        if disposition.inbox_entry_id != inbox_entry_id {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        Ok(Some(disposition))
    }
}

fn insert_branch(
    transaction: &Transaction<'_>,
    branch_id: BranchId,
    conversation_id: ConversationId,
    parent_branch_id: Option<BranchId>,
    forked_from_message_id: Option<MessageId>,
    created_at_ms: i64,
) -> Result<BranchRecord, MemoryStoreError> {
    let mut record = BranchRecord {
        branch_id,
        conversation_id,
        parent_branch_id,
        forked_from_message_id,
        created_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_branch_record(&record)?;
    let record_json = checked_json(&record)?;
    transaction.execute(
        "INSERT INTO branches(
            branch_id, conversation_id, parent_branch_id,
            forked_from_message_id, created_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            branch_id.to_string(),
            conversation_id.to_string(),
            parent_branch_id.map(|value| value.to_string()),
            forked_from_message_id.map(|value| value.to_string()),
            created_at_ms,
            record_json,
            record.integrity_sha256.as_bytes().as_slice()
        ],
    )?;
    Ok(record)
}

pub(crate) fn insert_message(
    transaction: &Transaction<'_>,
    message: &NewMessage,
) -> Result<MessageRecord, MemoryStoreError> {
    let branch = load_branch_record(transaction, message.branch_id)?;
    if branch.conversation_id != message.conversation_id {
        return Err(MemoryStoreError::NotFound);
    }
    validate_message_references(transaction, message)?;
    let digest = digest_json(message)?;
    transaction.execute(
        "INSERT INTO messages(
            message_id, conversation_id, branch_id, role, content,
            occurred_at_ms, parent_message_id, retry_of_message_id,
            edit_of_message_id, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            message.message_id.to_string(),
            message.conversation_id.to_string(),
            message.branch_id.to_string(),
            encode_message_role(message.role),
            message.content,
            message.occurred_at_ms,
            message.parent_message_id.map(|value| value.to_string()),
            message.retry_of_message_id.map(|value| value.to_string()),
            message.edit_of_message_id.map(|value| value.to_string()),
            digest.as_bytes().as_slice()
        ],
    )?;
    let seq = u64::try_from(transaction.last_insert_rowid())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("message seq"))?;
    let changed = transaction.execute(
        "UPDATE curation_states
         SET latest_seq = ?1, last_activity_at_ms = MAX(last_activity_at_ms, ?2)
         WHERE conversation_id = ?3 AND latest_seq < ?1",
        params![
            u64_to_i64(seq)?,
            message.occurred_at_ms,
            message.conversation_id.to_string()
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let record = MessageRecord {
        seq,
        message_id: message.message_id,
        conversation_id: message.conversation_id,
        branch_id: message.branch_id,
        role: message.role,
        content: message.content.clone(),
        occurred_at_ms: message.occurred_at_ms,
        parent_message_id: message.parent_message_id,
        retry_of_message_id: message.retry_of_message_id,
        edit_of_message_id: message.edit_of_message_id,
        integrity_sha256: digest,
    };
    invalidate_superseded_branch_sources(transaction, &record)?;
    Ok(record)
}

fn insert_time_context(
    transaction: &Transaction<'_>,
    message_id: MessageId,
    time_context: &TimeContext,
) -> Result<(), MemoryStoreError> {
    verify_time_context_shape(time_context)?;
    let record_json = checked_json(time_context)?;
    let digest = Sha256Digest::hash(record_json.as_bytes());
    transaction.execute(
        "INSERT INTO time_contexts(
            message_id, observed_utc_ms, owner_local_civil, owner_iana_zone,
            owner_utc_offset_seconds, session_started_at_ms,
            previous_owner_interaction_at_ms, previous_owner_gap,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            message_id.to_string(),
            time_context.observed_utc_ms,
            time_context.owner_local_civil,
            time_context.owner_iana_zone,
            time_context.owner_utc_offset_seconds,
            time_context.session_started_at_ms,
            time_context.previous_owner_interaction_at_ms,
            time_context.previous_owner_gap,
            record_json,
            digest.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn verify_time_context_shape(time_context: &TimeContext) -> Result<(), MemoryStoreError> {
    let expected = build_time_context(&TimeContextInput {
        observed_utc_ms: time_context.observed_utc_ms,
        owner_iana_zone: time_context.owner_iana_zone.clone(),
        session_started_at_ms: time_context.session_started_at_ms,
        previous_owner_interaction_at_ms: time_context.previous_owner_interaction_at_ms,
    })
    .map_err(|_| MemoryStoreError::InvalidStoredValue("time context"))?;
    if expected != *time_context {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

struct StoredTimeContextProjection {
    observed_utc_ms: i64,
    owner_local_civil: String,
    owner_iana_zone: String,
    owner_utc_offset_seconds: i32,
    session_started_at_ms: i64,
    previous_owner_interaction_at_ms: Option<i64>,
    previous_owner_gap: Option<String>,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

impl StoredTimeContextProjection {
    fn matches(&self, context: &TimeContext) -> bool {
        self.observed_utc_ms == context.observed_utc_ms
            && self.owner_local_civil == context.owner_local_civil
            && self.owner_iana_zone == context.owner_iana_zone
            && self.owner_utc_offset_seconds == context.owner_utc_offset_seconds
            && self.session_started_at_ms == context.session_started_at_ms
            && self.previous_owner_interaction_at_ms == context.previous_owner_interaction_at_ms
            && self.previous_owner_gap == context.previous_owner_gap
    }
}

fn validate_message_references(
    transaction: &Transaction<'_>,
    message: &NewMessage,
) -> Result<(), MemoryStoreError> {
    for reference in [
        message.parent_message_id,
        message.retry_of_message_id,
        message.edit_of_message_id,
    ]
    .into_iter()
    .flatten()
    {
        let same_conversation: bool = transaction.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM messages WHERE message_id = ?1 AND conversation_id = ?2
             )",
            params![reference.to_string(), message.conversation_id.to_string()],
            |row| row.get(0),
        )?;
        if !same_conversation {
            return Err(MemoryStoreError::NotFound);
        }
    }
    if (message.retry_of_message_id.is_some() || message.edit_of_message_id.is_some())
        && message.parent_message_id.is_none()
    {
        return Err(MemoryStoreError::InvalidInput("branch message lineage"));
    }
    if let Some(superseded_message_id) = message.retry_of_message_id.or(message.edit_of_message_id)
    {
        validate_superseding_message_lineage(transaction, message, superseded_message_id)?;
    }
    Ok(())
}

fn validate_superseding_message_lineage(
    transaction: &Transaction<'_>,
    message: &NewMessage,
    superseded_message_id: MessageId,
) -> Result<(), MemoryStoreError> {
    let replacement_branch = load_branch_record(transaction, message.branch_id)?;
    let superseded = load_message(transaction, superseded_message_id)?;
    let parent_message_id = message
        .parent_message_id
        .ok_or(MemoryStoreError::InvalidInput("branch message lineage"))?;
    if replacement_branch.parent_branch_id != Some(superseded.branch_id)
        || replacement_branch.forked_from_message_id != Some(parent_message_id)
        || superseded.message_id == parent_message_id
        || superseded.occurred_at_ms > message.occurred_at_ms
    {
        return Err(MemoryStoreError::InvalidInput(
            "superseding message lineage",
        ));
    }
    let fork_message = load_message(transaction, parent_message_id)?;
    if fork_message.branch_id != superseded.branch_id || fork_message.seq >= superseded.seq {
        return Err(MemoryStoreError::InvalidInput(
            "superseding message lineage",
        ));
    }
    Ok(())
}

fn invalidate_superseded_branch_sources(
    transaction: &Transaction<'_>,
    replacement: &MessageRecord,
) -> Result<(), MemoryStoreError> {
    let Some(superseded_message_id) = replacement
        .retry_of_message_id
        .or(replacement.edit_of_message_id)
    else {
        return Ok(());
    };
    let superseded = load_message(transaction, superseded_message_id)?;
    let conversation = load_conversation_record(transaction, replacement.conversation_id)?;
    let mut statement = transaction.prepare(
        "WITH RECURSIVE affected_branches(branch_id, minimum_seq) AS (
             SELECT ?1, ?2
             UNION ALL
             SELECT child.branch_id, 0
             FROM branches child
             JOIN affected_branches parent
               ON child.parent_branch_id = parent.branch_id
             JOIN messages fork_message
               ON fork_message.message_id = child.forked_from_message_id
             WHERE fork_message.seq >= parent.minimum_seq
         )
         SELECT m.seq, m.message_id, m.conversation_id, m.branch_id, m.role,
                m.content, m.occurred_at_ms, m.parent_message_id,
                m.retry_of_message_id, m.edit_of_message_id, m.integrity_sha256
         FROM messages m
         JOIN affected_branches affected ON affected.branch_id = m.branch_id
         WHERE m.seq >= affected.minimum_seq
         ORDER BY m.seq DESC",
    )?;
    let affected = statement
        .query_map(
            params![
                superseded.branch_id.to_string(),
                u64_to_i64(superseded.seq)?
            ],
            message_from_row,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    for source_message in affected {
        verify_message(&source_message)?;
        let source_type = match source_message.role {
            MessageRole::Owner => SourceType::OwnerMessage,
            MessageRole::Assistant => SourceType::ModelProposal,
            MessageRole::Tool | MessageRole::Controller => continue,
        };
        let source = RecordSource {
            source_type,
            source_id: source_message.message_id.to_string(),
            source_sha256: source_message.integrity_sha256,
            provenance: "superseded conversation branch".into(),
        };
        if source_is_deleted(transaction, conversation.scope.owner_id, &source)? {
            continue;
        }
        invalidate_source_in_transaction(
            transaction,
            &SourceDeletionRequest {
                operation_id: EventId::new(),
                authorizing_owner_id: conversation.scope.owner_id,
                source_type,
                source_id: source.source_id,
                source_sha256: source.source_sha256,
                occurred_at_ms: replacement.occurred_at_ms,
            },
        )?;
    }
    Ok(())
}

impl MemoryStore {
    /// Store a model-authored memory only as a reviewable candidate.
    ///
    /// # Errors
    ///
    /// Rejects invalid scope/provenance, ineligible conversations, suspected
    /// secrets, stale versions, and database failures.
    pub fn propose_memory(
        &mut self,
        draft: &MemoryDraft,
        event_id: EventId,
    ) -> Result<MemoryRecord, MemoryStoreError> {
        if draft.authority != MemoryAuthority::ModelProposal {
            return Err(MemoryStoreError::InvalidInput("model proposal authority"));
        }
        self.insert_memory_version(
            draft,
            MemoryState::MODEL_CANDIDATE,
            event_id,
            "memory.proposed",
        )
    }

    /// Store an explicit owner-authorized memory as recallable and owner-approved.
    ///
    /// # Errors
    ///
    /// Rejects invalid scope/provenance, ineligible conversations, suspected
    /// secrets, stale versions, and database failures.
    pub fn remember_owner(
        &mut self,
        draft: &MemoryDraft,
        event_id: EventId,
    ) -> Result<MemoryRecord, MemoryStoreError> {
        if !matches!(
            draft.authority,
            MemoryAuthority::OwnerExplicit | MemoryAuthority::OwnerCorrection
        ) {
            return Err(MemoryStoreError::InvalidInput("owner memory authority"));
        }
        self.insert_memory_version(
            draft,
            MemoryState::OWNER_APPROVED,
            event_id,
            if draft.authority == MemoryAuthority::OwnerCorrection {
                "memory.corrected"
            } else {
                "memory.remembered"
            },
        )
    }

    /// Store a controller-observed fact as recallable, verified advisory memory.
    ///
    /// This does not settle actions or satisfy completion evidence.
    ///
    /// # Errors
    ///
    /// Rejects non-controller authority and the same invalid inputs as owner
    /// memory admission.
    pub fn remember_controller_observation(
        &mut self,
        draft: &MemoryDraft,
        event_id: EventId,
        evidence: &EvidenceStore,
    ) -> Result<MemoryRecord, MemoryStoreError> {
        if draft.authority != MemoryAuthority::ControllerObserved {
            return Err(MemoryStoreError::InvalidInput(
                "controller memory authority",
            ));
        }
        verify_external_sources(&draft.sources, evidence)?;
        self.insert_memory_version(
            draft,
            MemoryState::CONTROLLER_VERIFIED,
            event_id,
            "memory.controller-observed",
        )
    }

    fn insert_memory_version(
        &mut self,
        draft: &MemoryDraft,
        state: MemoryState,
        event_id: EventId,
        event_kind: &'static str,
    ) -> Result<MemoryRecord, MemoryStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = insert_memory_version_in_transaction(
            &transaction,
            draft,
            state,
            event_id,
            event_kind,
            MemorySourceValidation::Standard,
        )?;
        enforce_owner_storage_quota(&transaction, draft.scope.owner_id, draft.created_at_ms)?;
        transaction.commit()?;
        Ok(record)
    }

    /// Compare-and-swap all three axes of a memory head state.
    ///
    /// # Errors
    ///
    /// Fails for stale version/state, an invalid transition, or database error.
    pub fn transition_memory(
        &mut self,
        transition: &MemoryTransition,
    ) -> Result<MemoryRecord, MemoryStoreError> {
        if !transition.memory_id.is_v7()
            || !transition.authorizing_owner_id.is_v7()
            || !transition.event_id.is_v7()
            || transition.expected_version == 0
            || transition.occurred_at_ms < 0
            || transition.expected_state.verification != MemoryVerification::Verified
                && transition.new_state.verification == MemoryVerification::Verified
            || !valid_state_transition(transition.expected_state, transition.new_state)
        {
            return Err(MemoryStoreError::InvalidInput("memory transition"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = load_memory_version(
            &transaction,
            transition.memory_id,
            transition.expected_version,
        )?;
        if record.scope.owner_id != transition.authorizing_owner_id
            || record.integrity_sha256 != transition.expected_integrity_sha256
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let changed = transaction.execute(
            "UPDATE memory_heads
             SET admission = ?6, verification = ?7, lifecycle = ?8,
                 updated_at_ms = ?9
             WHERE memory_id = ?1 AND current_version = ?2
               AND admission = ?3 AND verification = ?4 AND lifecycle = ?5",
            params![
                transition.memory_id.to_string(),
                u64_to_i64(transition.expected_version)?,
                encode_admission(transition.expected_state.admission),
                encode_verification(transition.expected_state.verification),
                encode_lifecycle(transition.expected_state.lifecycle),
                encode_admission(transition.new_state.admission),
                encode_verification(transition.new_state.verification),
                encode_lifecycle(transition.new_state.lifecycle),
                transition.occurred_at_ms
            ],
        )?;
        if changed != 1 {
            return Err(MemoryStoreError::StaleRevision);
        }
        let mut record = record;
        record.state = transition.new_state;
        replace_memory_index(
            &transaction,
            &record,
            transition.expected_state.is_recallable(),
        )?;
        if !transition.expected_state.is_recallable()
            && transition.new_state.is_recallable()
            && let Some(superseded) = record.supersedes
        {
            supersede_other_memory(&transaction, superseded, &record, transition.occurred_at_ms)?;
        }
        append_memory_event(
            &transaction,
            transition.event_id,
            &record,
            memory_state_event_kind(transition.expected_state, transition.new_state),
            transition.occurred_at_ms,
        )?;
        reconcile_noncurrent_topics(&transaction)?;
        transaction.commit()?;
        Ok(record)
    }

    /// Load and integrity-check the current version of a memory record for a
    /// controller audit. This method can return non-recallable history and is not
    /// an authorized prompt-retrieval path; use [`Self::retrieve_memory_exact`]
    /// when assembling model context.
    ///
    /// # Errors
    ///
    /// Returns not-found, malformed-state, or integrity errors.
    pub fn current_memory(&self, memory_id: MemoryId) -> Result<MemoryRecord, MemoryStoreError> {
        let (version, state) =
            memory_head(&self.connection, memory_id)?.ok_or(MemoryStoreError::NotFound)?;
        let mut record = load_memory_version(&self.connection, memory_id, version)?;
        record.state = state;
        Ok(record)
    }

    /// List the current, recallable global records for an authenticated owner.
    ///
    /// # Errors
    ///
    /// Returns a storage or integrity error for unreadable records.
    pub fn owner_global_memories(
        &self,
        owner_id: OwnerId,
        at_ms: i64,
    ) -> Result<Vec<MemoryRecord>, MemoryStoreError> {
        let scope = ContextScope {
            owner_id,
            profile_id: None,
            project_id: None,
            conversation_id: None,
        };
        validate_query_scope(&scope)?;
        if !memory_recall_enabled(&self.connection, owner_id, None)? {
            return Ok(Vec::new());
        }
        let mut query = self.connection.prepare(
            "SELECT h.memory_id FROM memory_heads h
             JOIN memory_versions v ON h.memory_id = v.memory_id AND h.current_version = v.version
             WHERE v.owner_id = ?1 AND v.scope_kind = 'owner_global' AND h.lifecycle = 'current'
             ORDER BY h.updated_at_ms DESC, h.memory_id DESC",
        )?;
        let mut memories = Vec::new();
        for key in query.query_map([owner_id.to_string()], |row| row.get::<_, String>(0))? {
            let record = self.current_memory(parse_memory_id(&key?)?)?;
            if record.state.is_recallable()
                && memory_is_applicable(&record, at_ms)
                && memory_derivation_is_current(&self.connection, &record, 0)?
            {
                memories.push(record);
            }
        }
        Ok(memories)
    }

    /// Retrieve one exact current memory ID for an authorized scope and
    /// applicable instant.
    ///
    /// Missing, non-recallable, expired, future, or out-of-scope records all
    /// return `None`, avoiding a cross-scope existence oracle. The returned hit
    /// carries the same exact source provenance as lexical retrieval.
    ///
    /// # Errors
    ///
    /// Fails for malformed scope, identity, time, or corrupt stored state.
    pub fn retrieve_memory_exact(
        &self,
        memory_id: MemoryId,
        scope: &ContextScope,
        applicability: &ClaimApplicability,
        applicable_at_ms: i64,
    ) -> Result<Option<RetrievalHit>, MemoryStoreError> {
        validate_exact_retrieval(memory_id.is_v7(), scope, applicability, applicable_at_ms)?;
        if !memory_recall_enabled(&self.connection, scope.owner_id, scope.profile_id)? {
            return Ok(None);
        }
        let Some((version, state)) = memory_head(&self.connection, memory_id)? else {
            return Ok(None);
        };
        if !state.is_recallable() {
            return Ok(None);
        }
        let mut record = load_memory_version(&self.connection, memory_id, version)?;
        record.state = state;
        if !scope_allows_memory(scope, applicability, &record)
            || !memory_is_applicable(&record, applicable_at_ms)
            || !memory_derivation_is_current(&self.connection, &record, 0)?
        {
            return Ok(None);
        }
        Ok(Some(memory_hit(record, 0, scope, applicability)))
    }

    /// Resolve one exact owner-message source behind a selected memory hit.
    /// This is a bounded, handle-first fallback for details omitted by a lossy
    /// memory card; it is not a free-form raw-history search.
    ///
    /// # Errors
    ///
    /// Rejects stale/foreign/tampered hits, non-owner-message sources,
    /// invalid bounds or source ordinals, oversized content, and corrupt
    /// underlying message bytes.
    pub fn retrieve_memory_source_message(
        &self,
        hit: &RetrievalHit,
        source_ordinal: u32,
        scope: &ContextScope,
        applicability: &ClaimApplicability,
        applicable_at_ms: i64,
        maximum_utf8_bytes: u32,
    ) -> Result<MessageRecord, MemoryStoreError> {
        if hit.explanation.domain != RetrievalDomain::Memory
            || maximum_utf8_bytes == 0
            || maximum_utf8_bytes > u32::try_from(MAX_RECORD_BYTES).unwrap_or(u32::MAX)
        {
            return Err(MemoryStoreError::InvalidInput("memory source fallback"));
        }
        let memory_id = parse_memory_id(&hit.stable_id)?;
        let current = self
            .retrieve_memory_exact(memory_id, scope, applicability, applicable_at_ms)?
            .ok_or(MemoryStoreError::NotFound)?;
        if current.version != hit.version
            || current.integrity_sha256 != hit.integrity_sha256
            || current.explanation.sources != hit.explanation.sources
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let source = current
            .explanation
            .sources
            .get(
                usize::try_from(source_ordinal)
                    .map_err(|_| MemoryStoreError::InvalidInput("memory source ordinal"))?,
            )
            .ok_or(MemoryStoreError::InvalidInput("memory source ordinal"))?;
        if source.source_type != SourceType::OwnerMessage {
            return Err(MemoryStoreError::InvalidInput("memory source type"));
        }
        let message = load_message(&self.connection, parse_message_id(&source.source_id)?)?;
        if message.role != MessageRole::Owner
            || message.integrity_sha256 != source.source_sha256
            || message.content.len()
                > usize::try_from(maximum_utf8_bytes)
                    .map_err(|_| MemoryStoreError::InvalidInput("memory source size"))?
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        Ok(message)
    }
}

#[derive(Clone, Copy)]
enum MemorySourceValidation {
    Standard,
    CuratedOwnerMessages,
}

fn insert_memory_version_in_transaction(
    transaction: &Transaction<'_>,
    draft: &MemoryDraft,
    state: MemoryState,
    event_id: EventId,
    event_kind: &'static str,
    source_validation: MemorySourceValidation,
) -> Result<MemoryRecord, MemoryStoreError> {
    validate_memory_insertion(transaction, draft, event_id, source_validation)?;
    ensure_memory_controls(transaction, draft.scope.owner_id, None, draft.created_at_ms)?;
    ensure_memory_controls(
        transaction,
        draft.scope.owner_id,
        draft.scope.profile_id,
        draft.created_at_ms,
    )?;
    let (record, prior) = prepare_memory_record(transaction, draft, state)?;
    write_memory_version(transaction, &record)?;
    insert_memory_sources(
        transaction,
        record.memory_id,
        record.version,
        &record.sources,
    )?;
    write_memory_head(transaction, &record, prior.map(|value| value.0))?;
    replace_memory_index(
        transaction,
        &record,
        prior.is_some_and(|(_, state)| state.is_recallable()),
    )?;
    append_memory_event(
        transaction,
        event_id,
        &record,
        event_kind,
        draft.observed_at_ms,
    )?;
    if state.is_recallable()
        && let Some(superseded) = draft.supersedes
    {
        supersede_other_memory(transaction, superseded, &record, draft.observed_at_ms)?;
    }
    Ok(record)
}

fn validate_memory_insertion(
    transaction: &Transaction<'_>,
    draft: &MemoryDraft,
    event_id: EventId,
    source_validation: MemorySourceValidation,
) -> Result<(), MemoryStoreError> {
    validate_memory_draft(draft)?;
    reject_secret(&draft.content)?;
    reject_secret(&draft.provenance)?;
    if !event_id.is_v7() {
        return Err(MemoryStoreError::InvalidInput("memory event identity"));
    }
    ensure_applicability_scope(transaction, &draft.scope, &draft.applicability)?;
    match source_validation {
        MemorySourceValidation::Standard => ensure_memory_sources_eligible(transaction, draft),
        MemorySourceValidation::CuratedOwnerMessages => {
            ensure_curated_memory_sources_eligible(transaction, draft)
        }
    }?;
    ensure_memory_derivation_eligible(transaction, draft)
}

fn prepare_memory_record(
    transaction: &Transaction<'_>,
    draft: &MemoryDraft,
    state: MemoryState,
) -> Result<(MemoryRecord, Option<(u64, MemoryState)>), MemoryStoreError> {
    let prior = memory_head(transaction, draft.memory_id)?;
    match (prior, draft.authority) {
        (
            Some((
                _,
                MemoryState {
                    lifecycle: MemoryLifecycle::Current,
                    ..
                },
            )),
            MemoryAuthority::OwnerCorrection,
        )
        | (
            None,
            MemoryAuthority::OwnerExplicit
            | MemoryAuthority::ModelProposal
            | MemoryAuthority::ControllerObserved,
        ) => {}
        _ => return Err(MemoryStoreError::StaleRevision),
    }
    validate_prior_memory_version(transaction, draft, prior)?;
    let version = next_version(
        prior,
        draft
            .expected_prior
            .as_ref()
            .map(|reference| reference.version),
    )?;
    let mut record = MemoryRecord {
        memory_id: draft.memory_id,
        version,
        scope_kind: draft.scope_kind,
        scope: draft.scope.clone(),
        applicability: draft.applicability.clone(),
        kind: draft.kind,
        content: draft.content.clone(),
        sources: draft.sources.clone(),
        provenance: draft.provenance.clone(),
        derivation: draft.derivation.clone(),
        authority: draft.authority,
        state,
        created_at_ms: draft.created_at_ms,
        observed_at_ms: draft.observed_at_ms,
        valid_from_ms: draft.valid_from_ms,
        valid_until_ms: draft.valid_until_ms,
        retention: draft.retention.clone(),
        supersedes: draft.supersedes,
        corrects: draft.corrects,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_memory_record(&record)?;
    Ok((record, prior))
}

fn validate_prior_memory_version(
    transaction: &Transaction<'_>,
    draft: &MemoryDraft,
    prior: Option<(u64, MemoryState)>,
) -> Result<(), MemoryStoreError> {
    let Some((prior_version, _)) = prior else {
        return Ok(());
    };
    let expected = draft
        .expected_prior
        .as_ref()
        .ok_or(MemoryStoreError::StaleRevision)?;
    let prior_record = load_memory_version(transaction, draft.memory_id, prior_version)?;
    if expected.memory_id != draft.memory_id
        || expected.version != prior_version
        || expected.integrity_sha256 != prior_record.integrity_sha256
        || prior_record.scope_kind != draft.scope_kind
        || prior_record.scope != draft.scope
        || !same_claim_namespace(&prior_record.applicability, &draft.applicability)
        || prior_record.kind != draft.kind
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn write_memory_version(
    transaction: &Transaction<'_>,
    record: &MemoryRecord,
) -> Result<(), MemoryStoreError> {
    let record_json = checked_json(record)?;
    transaction.execute(
        "INSERT INTO memory_versions(
            memory_id, version, owner_id, profile_id, project_id,
            conversation_id, task_id, branch_id, workspace_revision,
            scope_kind, kind, authority, content, created_at_ms,
            observed_at_ms, valid_from_ms, valid_until_ms, expires_at_ms,
            delete_with_sources, record_json, integrity_sha256
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
            ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21
         )",
        params![
            record.memory_id.to_string(),
            u64_to_i64(record.version)?,
            record.scope.owner_id.to_string(),
            record.scope.profile_id.map(|value| value.to_string()),
            record.scope.project_id.map(|value| value.to_string()),
            record.scope.conversation_id.map(|value| value.to_string()),
            record.applicability.task_id.map(|value| value.to_string()),
            record
                .applicability
                .branch_id
                .map(|value| value.to_string()),
            record.applicability.workspace_revision,
            encode_memory_scope(record.scope_kind),
            encode_memory_kind(record.kind),
            encode_memory_authority(record.authority),
            record.content,
            record.created_at_ms,
            record.observed_at_ms,
            record.valid_from_ms,
            record.valid_until_ms,
            record.retention.expires_at_ms,
            bool_to_i64(record.retention.delete_when_all_sources_deleted),
            record_json,
            record.integrity_sha256.as_bytes().as_slice()
        ],
    )?;
    Ok(())
}

fn write_memory_head(
    transaction: &Transaction<'_>,
    record: &MemoryRecord,
    prior_version: Option<u64>,
) -> Result<(), MemoryStoreError> {
    let changed = if let Some(prior_version) = prior_version {
        transaction.execute(
            "UPDATE memory_heads
             SET current_version = ?2, admission = ?3, verification = ?4,
                 lifecycle = ?5, updated_at_ms = ?6
             WHERE memory_id = ?1 AND current_version = ?7",
            params![
                record.memory_id.to_string(),
                u64_to_i64(record.version)?,
                encode_admission(record.state.admission),
                encode_verification(record.state.verification),
                encode_lifecycle(record.state.lifecycle),
                record.observed_at_ms,
                u64_to_i64(prior_version)?
            ],
        )?
    } else {
        transaction.execute(
            "INSERT INTO memory_heads(
                memory_id, current_version, admission, verification,
                lifecycle, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.memory_id.to_string(),
                u64_to_i64(record.version)?,
                encode_admission(record.state.admission),
                encode_verification(record.state.verification),
                encode_lifecycle(record.state.lifecycle),
                record.observed_at_ms
            ],
        )?
    };
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn ensure_memory_derivation_eligible(
    connection: &Connection,
    draft: &MemoryDraft,
) -> Result<(), MemoryStoreError> {
    let Some(derivation) = &draft.derivation else {
        return Ok(());
    };
    for parent in &derivation.parents {
        let DerivationParent::Memory(reference) = parent else {
            return Err(MemoryStoreError::InvalidInput(
                "external knowledge cannot derive owner memory",
            ));
        };
        if reference.memory_id == draft.memory_id {
            return Err(MemoryStoreError::InvalidInput("derivation cycle"));
        }
        let mut record = load_memory_version(connection, reference.memory_id, reference.version)?;
        let current =
            memory_head(connection, reference.memory_id)?.ok_or(MemoryStoreError::StaleRevision)?;
        if record.integrity_sha256 != reference.integrity_sha256
            || current.0 != reference.version
            || current.1.lifecycle != MemoryLifecycle::Current
            || current.1.verification == MemoryVerification::Disputed
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        record.state = current.1;
        if !memory_derivation_is_current(connection, &record, 0)? {
            return Err(MemoryStoreError::StaleRevision);
        }
        ensure_derivation_scope_and_time(
            &draft.scope,
            &draft.applicability,
            derivation.occurred_at_ms,
            &record.scope,
            &record.applicability,
            record.created_at_ms,
        )?;
    }
    Ok(())
}

fn ensure_knowledge_derivation_eligible(
    connection: &Connection,
    draft: &KnowledgeDraft,
) -> Result<(), MemoryStoreError> {
    let Some(derivation) = &draft.derivation else {
        return Ok(());
    };
    for parent in &derivation.parents {
        match parent {
            DerivationParent::Memory(reference) => {
                let mut record =
                    load_memory_version(connection, reference.memory_id, reference.version)?;
                let current = memory_head(connection, reference.memory_id)?
                    .ok_or(MemoryStoreError::StaleRevision)?;
                if record.integrity_sha256 != reference.integrity_sha256
                    || current.0 != reference.version
                    || current.1.lifecycle != MemoryLifecycle::Current
                    || current.1.verification == MemoryVerification::Disputed
                {
                    return Err(MemoryStoreError::StaleRevision);
                }
                record.state = current.1;
                if !memory_derivation_is_current(connection, &record, 0)? {
                    return Err(MemoryStoreError::StaleRevision);
                }
                ensure_derivation_scope_and_time(
                    &draft.scope,
                    &draft.applicability,
                    derivation.occurred_at_ms,
                    &record.scope,
                    &record.applicability,
                    record.created_at_ms,
                )?;
            }
            DerivationParent::NewKnowledge(reference) => {
                if reference.knowledge_id == draft.knowledge_id {
                    return Err(MemoryStoreError::InvalidInput("derivation cycle"));
                }
                let mut record =
                    load_knowledge_version(connection, reference.knowledge_id, reference.version)?;
                let current = knowledge_head(connection, reference.knowledge_id)?
                    .ok_or(MemoryStoreError::StaleRevision)?;
                if record.integrity_sha256 != reference.integrity_sha256
                    || current.0 != reference.version
                    || current.1.lifecycle != MemoryLifecycle::Current
                    || current.1.verification == MemoryVerification::Disputed
                {
                    return Err(MemoryStoreError::StaleRevision);
                }
                record.state = current.1;
                if !knowledge_derivation_is_current(connection, &record, 0)? {
                    return Err(MemoryStoreError::StaleRevision);
                }
                ensure_derivation_scope_and_time(
                    &draft.scope,
                    &draft.applicability,
                    derivation.occurred_at_ms,
                    &record.scope,
                    &record.applicability,
                    record.created_at_ms,
                )?;
            }
        }
    }
    Ok(())
}

fn ensure_derivation_scope_and_time(
    child_scope: &ContextScope,
    child_applicability: &ClaimApplicability,
    occurred_at_ms: i64,
    parent_scope: &ContextScope,
    parent_applicability: &ClaimApplicability,
    parent_created_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    if !scope_allows(child_scope, parent_scope)
        || !applicability_allows(child_applicability, parent_applicability)
        || occurred_at_ms < parent_created_at_ms
    {
        return Err(MemoryStoreError::InvalidInput(
            "derivation scope, applicability, or time",
        ));
    }
    Ok(())
}

fn derivation_parent_is_current_memory(
    connection: &Connection,
    reference: MemoryRevisionRef,
) -> Result<bool, MemoryStoreError> {
    Ok(
        memory_head(connection, reference.memory_id)?.is_some_and(|(version, state)| {
            version == reference.version
                && state.lifecycle == MemoryLifecycle::Current
                && state.verification != MemoryVerification::Disputed
        }),
    )
}

fn derivation_parent_is_current_knowledge(
    connection: &Connection,
    reference: KnowledgeRevisionRef,
) -> Result<bool, MemoryStoreError> {
    Ok(
        knowledge_head(connection, reference.knowledge_id)?.is_some_and(|(version, state)| {
            version == reference.version
                && state.lifecycle == MemoryLifecycle::Current
                && state.verification != MemoryVerification::Disputed
        }),
    )
}

fn ensure_memory_sources_eligible(
    transaction: &Transaction<'_>,
    draft: &MemoryDraft,
) -> Result<(), MemoryStoreError> {
    ensure_sources_not_deleted(transaction, draft.scope.owner_id, &draft.sources)?;
    let required_source = match draft.authority {
        MemoryAuthority::OwnerExplicit | MemoryAuthority::OwnerCorrection => {
            SourceType::OwnerMessage
        }
        MemoryAuthority::ModelProposal => SourceType::ModelProposal,
        MemoryAuthority::ControllerObserved => SourceType::ControllerEvidence,
        MemoryAuthority::ExternalUntrusted => {
            return Err(MemoryStoreError::InvalidInput(
                "external claims belong in New Knowledge",
            ));
        }
    };
    if !draft
        .sources
        .iter()
        .any(|source| source.source_type == required_source)
        || draft
            .sources
            .iter()
            .any(|source| source.source_type != required_source)
    {
        return Err(MemoryStoreError::InvalidInput("memory source authority"));
    }
    for source in &draft.sources {
        if matches!(
            source.source_type,
            SourceType::OwnerMessage | SourceType::ModelProposal
        ) {
            let message_id = parse_message_id(&source.source_id)?;
            let eligible: Option<SourceConversationObservation> = transaction
                .query_row(
                    "SELECT c.temporary, c.contribution_enabled, c.owner_id,
                            c.profile_id, c.project_id, c.conversation_id,
                            m.branch_id, m.role, m.integrity_sha256
                     FROM messages m
                     JOIN conversations c ON c.conversation_id = m.conversation_id
                     WHERE m.message_id = ?1",
                    [message_id.to_string()],
                    |row| {
                        Ok(SourceConversationObservation {
                            temporary: row.get(0)?,
                            contribution_enabled: row.get(1)?,
                            owner: row.get(2)?,
                            profile: row.get(3)?,
                            project: row.get(4)?,
                            conversation: row.get(5)?,
                            branch: row.get(6)?,
                            role: row.get(7)?,
                            source_digest: row.get(8)?,
                        })
                    },
                )
                .optional()?;
            let Some(eligible) = eligible else {
                return Err(MemoryStoreError::NotFound);
            };
            if eligible.temporary || !eligible.contribution_enabled {
                return Err(MemoryStoreError::ContributionDisabled);
            }
            let source_scope = ContextScope {
                owner_id: parse_owner_id(&eligible.owner)?,
                profile_id: eligible
                    .profile
                    .as_deref()
                    .map(parse_profile_id)
                    .transpose()?,
                project_id: eligible
                    .project
                    .as_deref()
                    .map(parse_project_id)
                    .transpose()?,
                conversation_id: Some(parse_conversation_id(&eligible.conversation)?),
            };
            if !scope_allows_source(draft.scope_kind, &draft.scope, &source_scope) {
                return Err(MemoryStoreError::InvalidInput("source scope mismatch"));
            }
            if draft
                .applicability
                .branch_id
                .is_some_and(|value| value.to_string() != eligible.branch)
            {
                return Err(MemoryStoreError::InvalidInput("source branch mismatch"));
            }
            let expected_role = match source.source_type {
                SourceType::OwnerMessage => MessageRole::Owner,
                SourceType::ModelProposal => MessageRole::Assistant,
                _ => unreachable!("message source types filtered above"),
            };
            if sql_message_role(&eligible.role, 7)? != expected_role {
                return Err(MemoryStoreError::InvalidInput("source role mismatch"));
            }
            if decode_digest(&eligible.source_digest)? != source.source_sha256 {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            ensure_message_disposition_allows_memory(transaction, message_id, source.source_type)?;
        }
    }
    Ok(())
}

fn ensure_curated_memory_sources_eligible(
    transaction: &Transaction<'_>,
    draft: &MemoryDraft,
) -> Result<(), MemoryStoreError> {
    ensure_sources_not_deleted(transaction, draft.scope.owner_id, &draft.sources)?;
    if !matches!(
        draft.authority,
        MemoryAuthority::ModelProposal | MemoryAuthority::OwnerExplicit
    ) || draft.sources.is_empty()
        || draft
            .sources
            .iter()
            .any(|source| source.source_type != SourceType::OwnerMessage)
    {
        return Err(MemoryStoreError::InvalidInput("curated memory sources"));
    }
    for source in &draft.sources {
        let message_id = parse_message_id(&source.source_id)?;
        let observation: Option<CuratedSourceObservation> = transaction
            .query_row(
                "SELECT c.temporary, c.contribution_enabled, c.owner_id,
                        c.profile_id, c.project_id, c.conversation_id,
                        m.branch_id, d.kind, m.integrity_sha256
                 FROM messages m JOIN conversations c
                   ON c.conversation_id = m.conversation_id
                 JOIN inbox i ON i.source_message_id = m.message_id
                 JOIN dispositions d ON d.inbox_entry_id = i.inbox_entry_id
                 WHERE m.message_id = ?1 AND m.role = 'owner'",
                [message_id.to_string()],
                |row| {
                    Ok(CuratedSourceObservation {
                        temporary: row.get(0)?,
                        contribution_enabled: row.get(1)?,
                        owner_id: row.get(2)?,
                        profile_id: row.get(3)?,
                        project_id: row.get(4)?,
                        conversation_id: row.get(5)?,
                        branch_id: row.get(6)?,
                        disposition_kind: row.get(7)?,
                        integrity_sha256: row.get(8)?,
                    })
                },
            )
            .optional()?;
        let Some(observation) = observation else {
            return Err(MemoryStoreError::DispositionDoesNotAuthorizeMemory);
        };
        let source_scope = ContextScope {
            owner_id: parse_owner_id(&observation.owner_id)?,
            profile_id: observation
                .profile_id
                .as_deref()
                .map(parse_profile_id)
                .transpose()?,
            project_id: observation
                .project_id
                .as_deref()
                .map(parse_project_id)
                .transpose()?,
            conversation_id: Some(parse_conversation_id(&observation.conversation_id)?),
        };
        if observation.temporary != 0
            || observation.contribution_enabled == 0
            || !scope_allows_source(draft.scope_kind, &draft.scope, &source_scope)
            || draft
                .applicability
                .branch_id
                .is_some_and(|value| value.to_string() != observation.branch_id)
            || decode_digest(&observation.integrity_sha256)? != source.source_sha256
            || draft.authority == MemoryAuthority::OwnerExplicit
                && observation.disposition_kind != "control"
        {
            return Err(MemoryStoreError::InvalidInput("curated memory source"));
        }
    }
    Ok(())
}

fn ensure_message_disposition_allows_memory(
    transaction: &Transaction<'_>,
    message_id: MessageId,
    source_type: SourceType,
) -> Result<(), MemoryStoreError> {
    let authorized: bool = match source_type {
        SourceType::OwnerMessage => transaction.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM inbox i JOIN dispositions d
                  ON d.inbox_entry_id = i.inbox_entry_id
                WHERE i.source_message_id = ?1 AND d.kind = 'control'
             )",
            [message_id.to_string()],
            |row| row.get(0),
        )?,
        SourceType::ModelProposal => transaction.query_row(
            "WITH RECURSIVE lineage(message_id, parent_message_id, role, depth) AS (
                SELECT message_id, parent_message_id, role, 0
                FROM messages WHERE message_id = ?1
                UNION ALL
                SELECT m.message_id, m.parent_message_id, m.role, l.depth + 1
                FROM messages m JOIN lineage l ON m.message_id = l.parent_message_id
                WHERE l.depth < 128
             )
             SELECT COALESCE((
                SELECT d.kind IN ('amend_active', 'replace_active', 'control')
                FROM lineage l
                LEFT JOIN inbox i ON i.source_message_id = l.message_id
                LEFT JOIN dispositions d ON d.inbox_entry_id = i.inbox_entry_id
                WHERE l.role = 'owner' ORDER BY l.depth LIMIT 1
             ), 0)",
            [message_id.to_string()],
            |row| row.get(0),
        )?,
        _ => return Err(MemoryStoreError::InvalidInput("memory source authority")),
    };
    if authorized {
        Ok(())
    } else {
        Err(MemoryStoreError::DispositionDoesNotAuthorizeMemory)
    }
}

fn verify_external_sources(
    sources: &[RecordSource],
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    for source in sources {
        if matches!(
            source.source_type,
            SourceType::OwnerMessage | SourceType::ModelProposal
        ) {
            return Err(MemoryStoreError::InvalidInput("external source type"));
        }
        evidence.verify(source.source_sha256)?;
    }
    Ok(())
}

fn ensure_sources_not_deleted(
    connection: &Connection,
    owner_id: OwnerId,
    sources: &[RecordSource],
) -> Result<(), MemoryStoreError> {
    for source in sources {
        let deleted_by = connection
            .query_row(
                "SELECT operation_id FROM source_deletion_tombstones
                 WHERE owner_id = ?1 AND source_type = ?2 AND source_id = ?3
                   AND source_sha256 = ?4",
                params![
                    owner_id.to_string(),
                    encode_source_type(source.source_type),
                    source.source_id,
                    source.source_sha256.as_bytes().as_slice(),
                ],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        if let Some(operation_id) = deleted_by {
            return Err(MemoryStoreError::SourceAlreadyDeleted { operation_id });
        }
    }
    Ok(())
}

struct SourceConversationObservation {
    temporary: bool,
    contribution_enabled: bool,
    owner: String,
    profile: Option<String>,
    project: Option<String>,
    conversation: String,
    branch: String,
    role: String,
    source_digest: Vec<u8>,
}

fn scope_allows_source(
    scope_kind: MemoryScope,
    record: &ContextScope,
    source: &ContextScope,
) -> bool {
    record.owner_id == source.owner_id
        && match scope_kind {
            MemoryScope::OwnerGlobal => true,
            MemoryScope::Profile => record.profile_id == source.profile_id,
            MemoryScope::Project => {
                record.profile_id == source.profile_id && record.project_id == source.project_id
            }
            MemoryScope::Conversation | MemoryScope::Task => record == source,
        }
}

fn ensure_applicability_scope(
    connection: &Connection,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
) -> Result<(), MemoryStoreError> {
    let Some(branch_id) = applicability.branch_id else {
        return Ok(());
    };
    let stored: Option<(String, Option<String>, Option<String>, String)> = connection
        .query_row(
            "SELECT c.owner_id, c.profile_id, c.project_id, c.conversation_id
             FROM branches b JOIN conversations c
               ON c.conversation_id = b.conversation_id
             WHERE b.branch_id = ?1",
            [branch_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((owner_id, profile_id, project_id, conversation_id)) = stored else {
        return Err(MemoryStoreError::NotFound);
    };
    if owner_id != scope.owner_id.to_string()
        || profile_id != scope.profile_id.map(|value| value.to_string())
        || project_id != scope.project_id.map(|value| value.to_string())
        || scope
            .conversation_id
            .is_some_and(|value| value.to_string() != conversation_id)
    {
        return Err(MemoryStoreError::InvalidInput("claim applicability scope"));
    }
    Ok(())
}

fn memory_head(
    connection: &Connection,
    memory_id: MemoryId,
) -> Result<Option<(u64, MemoryState)>, MemoryStoreError> {
    connection
        .query_row(
            "SELECT current_version, admission, verification, lifecycle
             FROM memory_heads WHERE memory_id = ?1",
            [memory_id.to_string()],
            |row| {
                Ok((
                    i64_to_u64(row.get(0)?, "memory version")?,
                    MemoryState {
                        admission: decode_admission(&row.get::<_, String>(1)?)?,
                        verification: decode_verification(&row.get::<_, String>(2)?)?,
                        lifecycle: decode_lifecycle(&row.get::<_, String>(3)?)?,
                    },
                ))
            },
        )
        .optional()
        .map_err(MemoryStoreError::from)
}

fn load_memory_version(
    connection: &Connection,
    memory_id: MemoryId,
    version: u64,
) -> Result<MemoryRecord, MemoryStoreError> {
    let record = load_memory_version_raw(connection, memory_id, version)?;
    let mut visiting = BTreeSet::new();
    validate_memory_derivation_tree(connection, &record, &mut visiting, 0)?;
    Ok(record)
}

fn load_memory_version_raw(
    connection: &Connection,
    memory_id: MemoryId,
    version: u64,
) -> Result<MemoryRecord, MemoryStoreError> {
    let stored: StoredMemoryProjection = connection
        .query_row(
            "SELECT owner_id, profile_id, project_id, conversation_id,
                    task_id, branch_id, workspace_revision, scope_kind, kind,
                    authority, content, created_at_ms, observed_at_ms,
                    valid_from_ms, valid_until_ms, expires_at_ms,
                    delete_with_sources, record_json, integrity_sha256
             FROM memory_versions
             WHERE memory_id = ?1 AND version = ?2",
            params![memory_id.to_string(), u64_to_i64(version)?],
            stored_memory_projection,
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: MemoryRecord = serde_json::from_str(&stored.record_json)?;
    let stored_digest = decode_digest(&stored.integrity_sha256)?;
    if record.memory_id != memory_id
        || record.version != version
        || record.integrity_sha256 != stored_digest
        || digest_memory_record(&record)? != stored_digest
        || !stored.matches(&record)
        || load_memory_sources(connection, memory_id, version)? != record.sources
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

struct StoredMemoryProjection {
    owner_id: String,
    profile_id: Option<String>,
    project_id: Option<String>,
    conversation_id: Option<String>,
    task_id: Option<String>,
    branch_id: Option<String>,
    workspace_revision: Option<String>,
    scope_kind: String,
    kind: String,
    authority: String,
    content: String,
    created_at_ms: i64,
    observed_at_ms: i64,
    valid_from_ms: Option<i64>,
    valid_until_ms: Option<i64>,
    expires_at_ms: Option<i64>,
    delete_with_sources: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

impl StoredMemoryProjection {
    fn matches(&self, record: &MemoryRecord) -> bool {
        self.owner_id == record.scope.owner_id.to_string()
            && self.profile_id == record.scope.profile_id.map(|value| value.to_string())
            && self.project_id == record.scope.project_id.map(|value| value.to_string())
            && self.conversation_id == record.scope.conversation_id.map(|value| value.to_string())
            && self.task_id == record.applicability.task_id.map(|value| value.to_string())
            && self.branch_id
                == record
                    .applicability
                    .branch_id
                    .map(|value| value.to_string())
            && self.workspace_revision == record.applicability.workspace_revision
            && self.scope_kind == encode_memory_scope(record.scope_kind)
            && self.kind == encode_memory_kind(record.kind)
            && self.authority == encode_memory_authority(record.authority)
            && self.content == record.content
            && self.created_at_ms == record.created_at_ms
            && self.observed_at_ms == record.observed_at_ms
            && self.valid_from_ms == record.valid_from_ms
            && self.valid_until_ms == record.valid_until_ms
            && self.expires_at_ms == record.retention.expires_at_ms
            && self.delete_with_sources
                == bool_to_i64(record.retention.delete_when_all_sources_deleted)
    }
}

fn stored_memory_projection(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMemoryProjection> {
    Ok(StoredMemoryProjection {
        owner_id: row.get(0)?,
        profile_id: row.get(1)?,
        project_id: row.get(2)?,
        conversation_id: row.get(3)?,
        task_id: row.get(4)?,
        branch_id: row.get(5)?,
        workspace_revision: row.get(6)?,
        scope_kind: row.get(7)?,
        kind: row.get(8)?,
        authority: row.get(9)?,
        content: row.get(10)?,
        created_at_ms: row.get(11)?,
        observed_at_ms: row.get(12)?,
        valid_from_ms: row.get(13)?,
        valid_until_ms: row.get(14)?,
        expires_at_ms: row.get(15)?,
        delete_with_sources: row.get(16)?,
        record_json: row.get(17)?,
        integrity_sha256: row.get(18)?,
    })
}

fn load_memory_sources(
    connection: &Connection,
    memory_id: MemoryId,
    version: u64,
) -> Result<Vec<RecordSource>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT source_type, source_id, source_sha256, provenance
         FROM memory_sources WHERE memory_id = ?1 AND version = ?2
         ORDER BY ordinal",
    )?;
    let rows = statement.query_map(
        params![memory_id.to_string(), u64_to_i64(version)?],
        source_from_row,
    )?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn insert_memory_sources(
    transaction: &Transaction<'_>,
    memory_id: MemoryId,
    version: u64,
    sources: &[RecordSource],
) -> Result<(), MemoryStoreError> {
    for (ordinal, source) in sources.iter().enumerate() {
        transaction.execute(
            "INSERT INTO memory_sources(
                memory_id, version, ordinal, source_type, source_id,
                source_sha256, provenance
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                memory_id.to_string(),
                u64_to_i64(version)?,
                i64::try_from(ordinal)
                    .map_err(|_| MemoryStoreError::InvalidInput("source count"))?,
                encode_source_type(source.source_type),
                source.source_id,
                source.source_sha256.as_bytes().as_slice(),
                source.provenance
            ],
        )?;
    }
    Ok(())
}

fn replace_memory_index(
    transaction: &Transaction<'_>,
    record: &MemoryRecord,
    prior_was_recallable: bool,
) -> Result<(), MemoryStoreError> {
    remove_search_index_row(
        transaction,
        "memory",
        &record.memory_id.to_string(),
        prior_was_recallable,
    )?;
    if record.state.is_recallable() {
        let stable_id = record.memory_id.to_string();
        let rowid: i64 = transaction.query_row(
            "INSERT INTO memory_fts_rows(stable_id) VALUES (?1) RETURNING fts_rowid",
            [&stable_id],
            |row| row.get(0),
        )?;
        let scope_partition = fts_partition_token(&record.scope, &record.applicability)?;
        let changed = transaction.execute(
            "INSERT INTO memory_fts(rowid, stable_id, version, scope_partition, content)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rowid,
                stable_id,
                record.version.to_string(),
                scope_partition,
                record.content
            ],
        )?;
        if changed != 1 {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn rebuild_search_projection_rows(transaction: &Transaction<'_>) -> Result<(), MemoryStoreError> {
    transaction.execute("DELETE FROM memory_fts", [])?;
    transaction.execute("DELETE FROM memory_fts_rows", [])?;
    let memory_versions = collect_version_ids(
        transaction,
        "SELECT h.memory_id, h.current_version
         FROM memory_heads h
         WHERE h.admission = 'recallable' AND h.lifecycle = 'current'
           AND h.verification <> 'disputed'
         ORDER BY h.memory_id",
    )?;
    for (stable_id, version) in memory_versions {
        let memory_id = parse_memory_id(&stable_id)?;
        let mut record = load_memory_version(transaction, memory_id, version)?;
        let (head_version, state) =
            memory_head(transaction, memory_id)?.ok_or(MemoryStoreError::IntegrityMismatch)?;
        if head_version != version || !state.is_recallable() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        record.state = state;
        replace_memory_index(transaction, &record, false)?;
    }

    transaction.execute("DELETE FROM knowledge_fts", [])?;
    transaction.execute("DELETE FROM knowledge_fts_rows", [])?;
    let knowledge_versions = collect_version_ids(
        transaction,
        "SELECT h.knowledge_id, h.current_version
         FROM knowledge_heads h
         WHERE h.admission = 'recallable' AND h.lifecycle = 'current'
           AND h.verification <> 'disputed'
         ORDER BY h.knowledge_id",
    )?;
    for (stable_id, version) in knowledge_versions {
        let knowledge_id = parse_knowledge_id(&stable_id)?;
        let mut record = load_knowledge_version(transaction, knowledge_id, version)?;
        let (head_version, state) = knowledge_head(transaction, knowledge_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if head_version != version || !state.is_recallable() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        record.state = state;
        replace_knowledge_index(transaction, &record, false)?;
    }
    Ok(())
}

fn remove_search_index_row(
    transaction: &Transaction<'_>,
    domain: &str,
    stable_id: &str,
    expected_present: bool,
) -> Result<(), MemoryStoreError> {
    let (lookup_sql, delete_fts_sql, delete_mapping_sql) = match domain {
        "memory" => (
            "SELECT fts_rowid FROM memory_fts_rows WHERE stable_id = ?1",
            "DELETE FROM memory_fts WHERE rowid = ?1",
            "DELETE FROM memory_fts_rows WHERE fts_rowid = ?1",
        ),
        "knowledge" => (
            "SELECT fts_rowid FROM knowledge_fts_rows WHERE stable_id = ?1",
            "DELETE FROM knowledge_fts WHERE rowid = ?1",
            "DELETE FROM knowledge_fts_rows WHERE fts_rowid = ?1",
        ),
        _ => return Err(MemoryStoreError::InvalidInput("search projection domain")),
    };
    let rowid = transaction
        .query_row(lookup_sql, [stable_id], |row| row.get::<_, i64>(0))
        .optional()?;
    if rowid.is_some() != expected_present {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    if let Some(rowid) = rowid
        && (transaction.execute(delete_fts_sql, [rowid])? != 1
            || transaction.execute(delete_mapping_sql, [rowid])? != 1)
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn append_memory_event(
    transaction: &Transaction<'_>,
    event_id: EventId,
    record: &MemoryRecord,
    event_kind: &str,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let payload = checked_json(&serde_json::json!({
        "authority": record.authority,
        "integrity_sha256": record.integrity_sha256,
        "state": record.state,
        "version": record.version
    }))?;
    transaction.execute(
        "INSERT INTO memory_events(
            event_id, memory_id, version, event_kind, occurred_at_ms, payload_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            event_id.to_string(),
            record.memory_id.to_string(),
            u64_to_i64(record.version)?,
            event_kind,
            occurred_at_ms,
            payload
        ],
    )?;
    Ok(())
}

fn supersede_other_memory(
    transaction: &Transaction<'_>,
    superseded: MemoryRevisionRef,
    replacement: &MemoryRecord,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    if superseded.memory_id == replacement.memory_id {
        return Err(MemoryStoreError::InvalidInput("self supersession"));
    }
    let Some((version, state)) = memory_head(transaction, superseded.memory_id)? else {
        return Err(MemoryStoreError::NotFound);
    };
    if state.lifecycle != MemoryLifecycle::Current {
        return Err(MemoryStoreError::StaleRevision);
    }
    let superseded_record = load_memory_version(transaction, superseded.memory_id, version)?;
    if version != superseded.version
        || superseded_record.integrity_sha256 != superseded.integrity_sha256
        || superseded_record.scope_kind != replacement.scope_kind
        || superseded_record.scope != replacement.scope
        || !same_claim_namespace(&superseded_record.applicability, &replacement.applicability)
    {
        return Err(MemoryStoreError::InvalidInput(
            "cross-scope memory supersession",
        ));
    }
    let changed = transaction.execute(
        "UPDATE memory_heads
         SET admission = 'candidate', lifecycle = 'superseded', updated_at_ms = ?6
         WHERE memory_id = ?1 AND current_version = ?2
           AND admission = ?3 AND verification = ?4 AND lifecycle = ?5",
        params![
            superseded.memory_id.to_string(),
            u64_to_i64(version)?,
            encode_admission(state.admission),
            encode_verification(state.verification),
            encode_lifecycle(state.lifecycle),
            occurred_at_ms
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    remove_search_index_row(
        transaction,
        "memory",
        &superseded.memory_id.to_string(),
        state.is_recallable(),
    )?;
    let mut record = superseded_record;
    record.state = MemoryState {
        admission: MemoryAdmission::Candidate,
        verification: state.verification,
        lifecycle: MemoryLifecycle::Superseded,
    };
    append_memory_event(
        transaction,
        EventId::new(),
        &record,
        "memory.superseded",
        occurred_at_ms,
    )
}

impl MemoryStore {
    /// Record a web/document-derived claim in the separate New Knowledge ledger.
    ///
    /// New Knowledge always begins as an external-untrusted candidate.
    ///
    /// # Errors
    ///
    /// Rejects memory-only kinds, missing external sources, suspected secrets,
    /// stale versions, invalid scope/time, and database failures.
    #[allow(clippy::too_many_lines)] // Keep one atomic version/head/index/event transaction linear.
    pub fn propose_knowledge(
        &mut self,
        draft: &KnowledgeDraft,
        event_id: EventId,
        evidence: &EvidenceStore,
    ) -> Result<KnowledgeRecord, MemoryStoreError> {
        validate_knowledge_draft(draft)?;
        reject_secret(&draft.content)?;
        reject_secret(&draft.provenance)?;
        verify_external_sources(&draft.sources, evidence)?;
        if !event_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("knowledge event identity"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_storage_quota(&transaction, draft.scope.owner_id, draft.observed_at_ms)?;
        ensure_applicability_scope(&transaction, &draft.scope, &draft.applicability)?;
        ensure_sources_not_deleted(&transaction, draft.scope.owner_id, &draft.sources)?;
        ensure_knowledge_derivation_eligible(&transaction, draft)?;
        let prior = knowledge_head(&transaction, draft.knowledge_id)?;
        let version = next_version(prior, None)?;
        let state = MemoryState::EXTERNAL_CANDIDATE;
        let mut record = KnowledgeRecord {
            knowledge_id: draft.knowledge_id,
            version,
            scope: draft.scope.clone(),
            applicability: draft.applicability.clone(),
            kind: draft.kind,
            content: draft.content.clone(),
            sources: draft.sources.clone(),
            provenance: draft.provenance.clone(),
            derivation: draft.derivation.clone(),
            authority: MemoryAuthority::ExternalUntrusted,
            state,
            created_at_ms: draft.created_at_ms,
            observed_at_ms: draft.observed_at_ms,
            valid_from_ms: draft.valid_from_ms,
            valid_until_ms: draft.valid_until_ms,
            retention: draft.retention.clone(),
            supersedes: draft.supersedes,
            corrects: draft.corrects,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        let digest = digest_knowledge_record(&record)?;
        record.integrity_sha256 = digest;
        let record_json = checked_json(&record)?;
        transaction.execute(
            "INSERT INTO knowledge_versions(
                knowledge_id, version, owner_id, profile_id, project_id,
                conversation_id, task_id, branch_id, workspace_revision,
                kind, content, created_at_ms, observed_at_ms, valid_from_ms,
                valid_until_ms, expires_at_ms, delete_with_sources,
                record_json, integrity_sha256
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
             )",
            params![
                draft.knowledge_id.to_string(),
                u64_to_i64(version)?,
                draft.scope.owner_id.to_string(),
                draft.scope.profile_id.map(|value| value.to_string()),
                draft.scope.project_id.map(|value| value.to_string()),
                draft.scope.conversation_id.map(|value| value.to_string()),
                draft.applicability.task_id.map(|value| value.to_string()),
                draft.applicability.branch_id.map(|value| value.to_string()),
                draft.applicability.workspace_revision,
                encode_memory_kind(draft.kind),
                draft.content,
                draft.created_at_ms,
                draft.observed_at_ms,
                draft.valid_from_ms,
                draft.valid_until_ms,
                draft.retention.expires_at_ms,
                bool_to_i64(draft.retention.delete_when_all_sources_deleted),
                record_json,
                digest.as_bytes().as_slice()
            ],
        )?;
        insert_knowledge_sources(&transaction, draft.knowledge_id, version, &draft.sources)?;
        if let Some((prior_version, _)) = prior {
            let changed = transaction.execute(
                "UPDATE knowledge_heads
                 SET current_version = ?2, admission = ?3, verification = ?4,
                     lifecycle = ?5, updated_at_ms = ?6
                 WHERE knowledge_id = ?1 AND current_version = ?7",
                params![
                    draft.knowledge_id.to_string(),
                    u64_to_i64(version)?,
                    encode_admission(state.admission),
                    encode_verification(state.verification),
                    encode_lifecycle(state.lifecycle),
                    draft.observed_at_ms,
                    u64_to_i64(prior_version)?
                ],
            )?;
            if changed != 1 {
                return Err(MemoryStoreError::StaleRevision);
            }
        } else {
            transaction.execute(
                "INSERT INTO knowledge_heads(
                    knowledge_id, current_version, admission, verification,
                    lifecycle, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    draft.knowledge_id.to_string(),
                    u64_to_i64(version)?,
                    encode_admission(state.admission),
                    encode_verification(state.verification),
                    encode_lifecycle(state.lifecycle),
                    draft.observed_at_ms
                ],
            )?;
        }
        replace_knowledge_index(
            &transaction,
            &record,
            prior.is_some_and(|(_, state)| state.is_recallable()),
        )?;
        append_knowledge_event(
            &transaction,
            event_id,
            &record,
            "knowledge.proposed",
            draft.observed_at_ms,
        )?;
        enforce_owner_storage_quota(&transaction, draft.scope.owner_id, draft.observed_at_ms)?;
        transaction.commit()?;
        Ok(record)
    }

    /// Compare-and-swap all three axes of a New Knowledge head state.
    ///
    /// Approval makes a claim retrievable but it remains external and advisory.
    ///
    /// # Errors
    ///
    /// Fails for stale state, invalid transitions, or database errors.
    pub fn transition_knowledge(
        &mut self,
        transition: &KnowledgeTransition,
    ) -> Result<KnowledgeRecord, MemoryStoreError> {
        if !transition.knowledge_id.is_v7()
            || !transition.authorizing_owner_id.is_v7()
            || !transition.event_id.is_v7()
            || transition.expected_version == 0
            || transition.occurred_at_ms < 0
            || transition.expected_state.verification != MemoryVerification::Verified
                && transition.new_state.verification == MemoryVerification::Verified
            || !valid_state_transition(transition.expected_state, transition.new_state)
        {
            return Err(MemoryStoreError::InvalidInput("knowledge transition"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = load_knowledge_version(
            &transaction,
            transition.knowledge_id,
            transition.expected_version,
        )?;
        if record.scope.owner_id != transition.authorizing_owner_id
            || record.integrity_sha256 != transition.expected_integrity_sha256
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let changed = transaction.execute(
            "UPDATE knowledge_heads
             SET admission = ?6, verification = ?7, lifecycle = ?8,
                 updated_at_ms = ?9
             WHERE knowledge_id = ?1 AND current_version = ?2
               AND admission = ?3 AND verification = ?4 AND lifecycle = ?5",
            params![
                transition.knowledge_id.to_string(),
                u64_to_i64(transition.expected_version)?,
                encode_admission(transition.expected_state.admission),
                encode_verification(transition.expected_state.verification),
                encode_lifecycle(transition.expected_state.lifecycle),
                encode_admission(transition.new_state.admission),
                encode_verification(transition.new_state.verification),
                encode_lifecycle(transition.new_state.lifecycle),
                transition.occurred_at_ms
            ],
        )?;
        if changed != 1 {
            return Err(MemoryStoreError::StaleRevision);
        }
        let mut record = record;
        record.state = transition.new_state;
        replace_knowledge_index(
            &transaction,
            &record,
            transition.expected_state.is_recallable(),
        )?;
        if !transition.expected_state.is_recallable()
            && transition.new_state.is_recallable()
            && let Some(superseded) = record.corrects.or(record.supersedes)
        {
            supersede_other_knowledge(
                &transaction,
                superseded,
                &record,
                transition.occurred_at_ms,
            )?;
        }
        append_knowledge_event(
            &transaction,
            transition.event_id,
            &record,
            knowledge_state_event_kind(transition.expected_state, transition.new_state),
            transition.occurred_at_ms,
        )?;
        transaction.commit()?;
        Ok(record)
    }

    /// Load and integrity-check the current version of a New Knowledge record
    /// for a controller audit. This is not a prompt-retrieval path.
    ///
    /// # Errors
    ///
    /// Returns not-found, malformed-state, or integrity errors.
    pub fn current_knowledge(
        &self,
        knowledge_id: KnowledgeId,
    ) -> Result<KnowledgeRecord, MemoryStoreError> {
        let (version, state) =
            knowledge_head(&self.connection, knowledge_id)?.ok_or(MemoryStoreError::NotFound)?;
        let mut record = load_knowledge_version(&self.connection, knowledge_id, version)?;
        record.state = state;
        Ok(record)
    }

    /// Retrieve one exact current New Knowledge ID for an authorized scope and
    /// applicable instant.
    ///
    /// Missing, non-recallable, expired, future, or out-of-scope records all
    /// return `None`. New Knowledge remains explicitly advisory in the result.
    ///
    /// # Errors
    ///
    /// Fails for malformed scope, identity, time, or corrupt stored state.
    pub fn retrieve_knowledge_exact(
        &self,
        knowledge_id: KnowledgeId,
        scope: &ContextScope,
        applicability: &ClaimApplicability,
        applicable_at_ms: i64,
    ) -> Result<Option<RetrievalHit>, MemoryStoreError> {
        validate_exact_retrieval(knowledge_id.is_v7(), scope, applicability, applicable_at_ms)?;
        let Some((version, state)) = knowledge_head(&self.connection, knowledge_id)? else {
            return Ok(None);
        };
        if !state.is_recallable() {
            return Ok(None);
        }
        let mut record = load_knowledge_version(&self.connection, knowledge_id, version)?;
        record.state = state;
        if !scope_allows(scope, &record.scope)
            || !applicability_allows(applicability, &record.applicability)
            || !knowledge_is_applicable(&record, applicable_at_ms)
            || !knowledge_derivation_is_current(&self.connection, &record, 0)?
        {
            return Ok(None);
        }
        Ok(Some(knowledge_hit(record, 0, scope, applicability)))
    }

    /// Remove one exact source revision from an owner's current records.
    ///
    /// Records with another source survive as a new immutable version with the
    /// deleted source removed. Records with no remaining source become
    /// non-recallable and deleted. The operation, head/index changes, topic
    /// reconciliation, and immutable non-content tombstone commit atomically.
    /// Retrying the same operation ID returns the exact prior receipt.
    ///
    /// # Errors
    ///
    /// Fails for invalid source identity/time or database errors.
    pub fn invalidate_source(
        &mut self,
        request: &SourceDeletionRequest,
    ) -> Result<SourceDeletionReceipt, MemoryStoreError> {
        if !request.operation_id.is_v7()
            || !request.authorizing_owner_id.is_v7()
            || !valid_text(&request.source_id, 1024)
            || request.occurred_at_ms < 0
        {
            return Err(MemoryStoreError::InvalidInput("source invalidation"));
        }
        reject_secret(&request.source_id)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let receipt = invalidate_source_in_transaction(&transaction, request)?;
        transaction.commit()?;
        Ok(receipt)
    }

    /// Atomically purge one owner conversation's private execution/context
    /// planes and retain only a non-content deletion receipt.
    ///
    /// Current memories supported by a deleted message are invalidated first;
    /// independently supported broader memories survive as a new source-reduced
    /// version. Content-addressed working-context objects are returned only as
    /// garbage-collection candidates because another subsystem may share the
    /// same digest. A successful commit is followed by a truncating WAL
    /// checkpoint. `VACUUM` remains an explicit offline maintenance action.
    ///
    /// # Errors
    ///
    /// Rejects wrong ownership, a stale conversation digest, malformed input,
    /// conflicting replay, corrupt state, or an incomplete WAL checkpoint.
    #[allow(clippy::too_many_lines)]
    pub fn delete_conversation(
        &mut self,
        request: &ConversationDeletionRequest,
    ) -> Result<ConversationDeletionReceipt, MemoryStoreError> {
        validate_conversation_deletion_request(request)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let receipt = if let Some(existing) =
            load_conversation_deletion_receipt(&transaction, request.operation_id)?
        {
            if !conversation_deletion_request_matches_receipt(request, &existing) {
                return Err(MemoryStoreError::StaleRevision);
            }
            existing
        } else {
            if let Some(existing_operation_id) = transaction
                .query_row(
                    "SELECT operation_id FROM conversation_deletion_tombstones
                     WHERE owner_id = ?1 AND conversation_id = ?2",
                    params![
                        request.authorizing_owner_id.to_string(),
                        request.conversation_id.to_string(),
                    ],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
            {
                return Err(MemoryStoreError::ConversationAlreadyDeleted {
                    operation_id: existing_operation_id,
                });
            }
            let conversation = load_conversation_record(&transaction, request.conversation_id)?;
            if conversation.scope.owner_id != request.authorizing_owner_id {
                return Err(MemoryStoreError::NotFound);
            }
            let conversation_sha256 = Sha256Digest::hash(checked_json(&conversation)?.as_bytes());
            if conversation_sha256 != request.expected_conversation_sha256
                || request.occurred_at_ms < conversation.created_at_ms
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            let (counts, purged_source_set_sha256, evidence_gc_candidates) =
                purge_conversation_in_transaction(&transaction, request)?;
            let (secure_delete, memory_fts_secure, knowledge_fts_secure) =
                secure_deletion_settings(&transaction)?;
            let mut receipt = ConversationDeletionReceipt {
                operation_id: request.operation_id,
                authorizing_owner_id: request.authorizing_owner_id,
                conversation_id: request.conversation_id,
                deleted_conversation_sha256: conversation_sha256,
                occurred_at_ms: request.occurred_at_ms,
                counts,
                purged_source_set_sha256,
                evidence_gc_candidates,
                database_secure_delete: secure_delete,
                fts_secure_delete: memory_fts_secure && knowledge_fts_secure,
                vacuum_recommended: true,
                integrity_sha256: Sha256Digest::from_bytes([0; 32]),
            };
            receipt.integrity_sha256 = digest_conversation_deletion_receipt(&receipt)?;
            write_conversation_deletion_receipt(&transaction, &receipt)?;
            receipt
        };
        transaction.commit()?;
        self.truncate_checkpoint()?;
        Ok(receipt)
    }

    /// Expire current records whose validity or retention time has elapsed.
    ///
    /// # Errors
    ///
    /// Fails for invalid time or database errors.
    pub fn expire_records(&mut self, at_ms: i64) -> Result<(u64, u64), MemoryStoreError> {
        if at_ms < 0 {
            return Err(MemoryStoreError::InvalidInput("expiry time"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let memory_changed = expire_memory(&transaction, at_ms)?;
        let knowledge_changed = expire_knowledge(&transaction, at_ms)?;
        reconcile_noncurrent_topics(&transaction)?;
        transaction.commit()?;
        Ok((memory_changed, knowledge_changed))
    }

    /// Expire weak automatic topics and stale inferred update candidates.
    ///
    /// Explicit owner memories, independently reinforced recallable memories,
    /// and unresolved disputes are not removed by this policy sweep.
    ///
    /// # Errors
    ///
    /// Rejects invalid time/policy and fails closed on corrupt or concurrently
    /// changed topic state.
    pub fn expire_curation_candidates(
        &mut self,
        at_ms: i64,
        policy: CurationPolicy,
    ) -> Result<u64, MemoryStoreError> {
        if at_ms < 0 {
            return Err(MemoryStoreError::InvalidInput("curation expiry time"));
        }
        validate_curation_policy(policy)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = expire_automatic_topics(&transaction, at_ms, policy.candidate_ttl_ms)?;
        transaction.commit()?;
        Ok(changed)
    }
}

fn knowledge_head(
    connection: &Connection,
    knowledge_id: KnowledgeId,
) -> Result<Option<(u64, MemoryState)>, MemoryStoreError> {
    connection
        .query_row(
            "SELECT current_version, admission, verification, lifecycle
             FROM knowledge_heads WHERE knowledge_id = ?1",
            [knowledge_id.to_string()],
            |row| {
                Ok((
                    i64_to_u64(row.get(0)?, "knowledge version")?,
                    MemoryState {
                        admission: decode_admission(&row.get::<_, String>(1)?)?,
                        verification: decode_verification(&row.get::<_, String>(2)?)?,
                        lifecycle: decode_lifecycle(&row.get::<_, String>(3)?)?,
                    },
                ))
            },
        )
        .optional()
        .map_err(MemoryStoreError::from)
}

fn load_knowledge_version(
    connection: &Connection,
    knowledge_id: KnowledgeId,
    version: u64,
) -> Result<KnowledgeRecord, MemoryStoreError> {
    let record = load_knowledge_version_raw(connection, knowledge_id, version)?;
    let mut visiting = BTreeSet::new();
    validate_knowledge_derivation_tree(connection, &record, &mut visiting, 0)?;
    Ok(record)
}

fn load_knowledge_version_raw(
    connection: &Connection,
    knowledge_id: KnowledgeId,
    version: u64,
) -> Result<KnowledgeRecord, MemoryStoreError> {
    let stored: StoredKnowledgeProjection = connection
        .query_row(
            "SELECT owner_id, profile_id, project_id, conversation_id,
                    task_id, branch_id, workspace_revision, kind, content,
                    created_at_ms, observed_at_ms, valid_from_ms, valid_until_ms,
                    expires_at_ms, delete_with_sources, record_json, integrity_sha256
             FROM knowledge_versions
             WHERE knowledge_id = ?1 AND version = ?2",
            params![knowledge_id.to_string(), u64_to_i64(version)?],
            stored_knowledge_projection,
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: KnowledgeRecord = serde_json::from_str(&stored.record_json)?;
    let stored_digest = decode_digest(&stored.integrity_sha256)?;
    if record.knowledge_id != knowledge_id
        || record.version != version
        || record.integrity_sha256 != stored_digest
        || digest_knowledge_record(&record)? != stored_digest
        || !stored.matches(&record)
        || load_knowledge_sources(connection, knowledge_id, version)? != record.sources
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

const MAX_DERIVATION_DEPTH: usize = 128;

fn validate_memory_derivation_tree(
    connection: &Connection,
    record: &MemoryRecord,
    visiting: &mut BTreeSet<(u8, String, u64)>,
    depth: usize,
) -> Result<(), MemoryStoreError> {
    if depth >= MAX_DERIVATION_DEPTH
        || !visiting.insert((0, record.memory_id.to_string(), record.version))
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let result = validate_memory_derivation_parents(connection, record, visiting, depth);
    visiting.remove(&(0, record.memory_id.to_string(), record.version));
    result
}

fn validate_memory_derivation_parents(
    connection: &Connection,
    record: &MemoryRecord,
    visiting: &mut BTreeSet<(u8, String, u64)>,
    depth: usize,
) -> Result<(), MemoryStoreError> {
    let Some(derivation) = &record.derivation else {
        return Ok(());
    };
    if record.authority != MemoryAuthority::ModelProposal
        || derivation.occurred_at_ms != record.created_at_ms
        || validate_derivation_spec(derivation).is_err()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for parent in &derivation.parents {
        let DerivationParent::Memory(reference) = parent else {
            return Err(MemoryStoreError::IntegrityMismatch);
        };
        let parent = load_memory_version_raw(connection, reference.memory_id, reference.version)?;
        if parent.integrity_sha256 != reference.integrity_sha256
            || !derivation_edge_is_valid(
                &record.scope,
                &record.applicability,
                derivation.occurred_at_ms,
                &parent.scope,
                &parent.applicability,
                parent.created_at_ms,
            )
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_memory_derivation_tree(connection, &parent, visiting, depth + 1)?;
    }
    Ok(())
}

fn validate_knowledge_derivation_tree(
    connection: &Connection,
    record: &KnowledgeRecord,
    visiting: &mut BTreeSet<(u8, String, u64)>,
    depth: usize,
) -> Result<(), MemoryStoreError> {
    if depth >= MAX_DERIVATION_DEPTH
        || !visiting.insert((1, record.knowledge_id.to_string(), record.version))
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let result = validate_knowledge_derivation_parents(connection, record, visiting, depth);
    visiting.remove(&(1, record.knowledge_id.to_string(), record.version));
    result
}

fn validate_knowledge_derivation_parents(
    connection: &Connection,
    record: &KnowledgeRecord,
    visiting: &mut BTreeSet<(u8, String, u64)>,
    depth: usize,
) -> Result<(), MemoryStoreError> {
    if record.authority != MemoryAuthority::ExternalUntrusted {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let Some(derivation) = &record.derivation else {
        return Ok(());
    };
    if derivation.occurred_at_ms != record.created_at_ms
        || validate_derivation_spec(derivation).is_err()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for parent in &derivation.parents {
        match parent {
            DerivationParent::Memory(reference) => {
                let parent =
                    load_memory_version_raw(connection, reference.memory_id, reference.version)?;
                if parent.integrity_sha256 != reference.integrity_sha256
                    || !derivation_edge_is_valid(
                        &record.scope,
                        &record.applicability,
                        derivation.occurred_at_ms,
                        &parent.scope,
                        &parent.applicability,
                        parent.created_at_ms,
                    )
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                validate_memory_derivation_tree(connection, &parent, visiting, depth + 1)?;
            }
            DerivationParent::NewKnowledge(reference) => {
                let parent = load_knowledge_version_raw(
                    connection,
                    reference.knowledge_id,
                    reference.version,
                )?;
                if parent.integrity_sha256 != reference.integrity_sha256
                    || !derivation_edge_is_valid(
                        &record.scope,
                        &record.applicability,
                        derivation.occurred_at_ms,
                        &parent.scope,
                        &parent.applicability,
                        parent.created_at_ms,
                    )
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                validate_knowledge_derivation_tree(connection, &parent, visiting, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn derivation_edge_is_valid(
    child_scope: &ContextScope,
    child_applicability: &ClaimApplicability,
    occurred_at_ms: i64,
    parent_scope: &ContextScope,
    parent_applicability: &ClaimApplicability,
    parent_created_at_ms: i64,
) -> bool {
    scope_allows(child_scope, parent_scope)
        && applicability_allows(child_applicability, parent_applicability)
        && occurred_at_ms >= parent_created_at_ms
}

fn memory_derivation_is_current(
    connection: &Connection,
    record: &MemoryRecord,
    depth: usize,
) -> Result<bool, MemoryStoreError> {
    if depth >= MAX_DERIVATION_DEPTH {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let Some(derivation) = &record.derivation else {
        return Ok(true);
    };
    if record.state.verification == MemoryVerification::OwnerApproved {
        return Ok(true);
    }
    for parent in &derivation.parents {
        let DerivationParent::Memory(reference) = parent else {
            return Err(MemoryStoreError::IntegrityMismatch);
        };
        if !derivation_parent_is_current_memory(connection, *reference)? {
            return Ok(false);
        }
        let mut parent =
            load_memory_version_raw(connection, reference.memory_id, reference.version)?;
        parent.state = memory_head(connection, reference.memory_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?
            .1;
        if !memory_derivation_is_current(connection, &parent, depth + 1)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn knowledge_derivation_is_current(
    connection: &Connection,
    record: &KnowledgeRecord,
    depth: usize,
) -> Result<bool, MemoryStoreError> {
    if depth >= MAX_DERIVATION_DEPTH {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let Some(derivation) = &record.derivation else {
        return Ok(true);
    };
    for parent in &derivation.parents {
        let parent_is_current = match parent {
            DerivationParent::Memory(reference) => {
                if derivation_parent_is_current_memory(connection, *reference)? {
                    let mut parent = load_memory_version_raw(
                        connection,
                        reference.memory_id,
                        reference.version,
                    )?;
                    parent.state = memory_head(connection, reference.memory_id)?
                        .ok_or(MemoryStoreError::IntegrityMismatch)?
                        .1;
                    memory_derivation_is_current(connection, &parent, depth + 1)?
                } else {
                    false
                }
            }
            DerivationParent::NewKnowledge(reference) => {
                if derivation_parent_is_current_knowledge(connection, *reference)? {
                    let parent = load_knowledge_version_raw(
                        connection,
                        reference.knowledge_id,
                        reference.version,
                    )?;
                    knowledge_derivation_is_current(connection, &parent, depth + 1)?
                } else {
                    false
                }
            }
        };
        if !parent_is_current {
            return Ok(false);
        }
    }
    Ok(true)
}

struct StoredKnowledgeProjection {
    owner_id: String,
    profile_id: Option<String>,
    project_id: Option<String>,
    conversation_id: Option<String>,
    task_id: Option<String>,
    branch_id: Option<String>,
    workspace_revision: Option<String>,
    kind: String,
    content: String,
    created_at_ms: i64,
    observed_at_ms: i64,
    valid_from_ms: Option<i64>,
    valid_until_ms: Option<i64>,
    expires_at_ms: Option<i64>,
    delete_with_sources: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

impl StoredKnowledgeProjection {
    fn matches(&self, record: &KnowledgeRecord) -> bool {
        self.owner_id == record.scope.owner_id.to_string()
            && self.profile_id == record.scope.profile_id.map(|value| value.to_string())
            && self.project_id == record.scope.project_id.map(|value| value.to_string())
            && self.conversation_id == record.scope.conversation_id.map(|value| value.to_string())
            && self.task_id == record.applicability.task_id.map(|value| value.to_string())
            && self.branch_id
                == record
                    .applicability
                    .branch_id
                    .map(|value| value.to_string())
            && self.workspace_revision == record.applicability.workspace_revision
            && self.kind == encode_memory_kind(record.kind)
            && self.content == record.content
            && self.created_at_ms == record.created_at_ms
            && self.observed_at_ms == record.observed_at_ms
            && self.valid_from_ms == record.valid_from_ms
            && self.valid_until_ms == record.valid_until_ms
            && self.expires_at_ms == record.retention.expires_at_ms
            && self.delete_with_sources
                == bool_to_i64(record.retention.delete_when_all_sources_deleted)
    }
}

fn stored_knowledge_projection(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StoredKnowledgeProjection> {
    Ok(StoredKnowledgeProjection {
        owner_id: row.get(0)?,
        profile_id: row.get(1)?,
        project_id: row.get(2)?,
        conversation_id: row.get(3)?,
        task_id: row.get(4)?,
        branch_id: row.get(5)?,
        workspace_revision: row.get(6)?,
        kind: row.get(7)?,
        content: row.get(8)?,
        created_at_ms: row.get(9)?,
        observed_at_ms: row.get(10)?,
        valid_from_ms: row.get(11)?,
        valid_until_ms: row.get(12)?,
        expires_at_ms: row.get(13)?,
        delete_with_sources: row.get(14)?,
        record_json: row.get(15)?,
        integrity_sha256: row.get(16)?,
    })
}

fn load_knowledge_sources(
    connection: &Connection,
    knowledge_id: KnowledgeId,
    version: u64,
) -> Result<Vec<RecordSource>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT source_type, source_id, source_sha256, provenance
         FROM knowledge_sources WHERE knowledge_id = ?1 AND version = ?2
         ORDER BY ordinal",
    )?;
    let rows = statement.query_map(
        params![knowledge_id.to_string(), u64_to_i64(version)?],
        source_from_row,
    )?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn insert_knowledge_sources(
    transaction: &Transaction<'_>,
    knowledge_id: KnowledgeId,
    version: u64,
    sources: &[RecordSource],
) -> Result<(), MemoryStoreError> {
    for (ordinal, source) in sources.iter().enumerate() {
        transaction.execute(
            "INSERT INTO knowledge_sources(
                knowledge_id, version, ordinal, source_type, source_id,
                source_sha256, provenance
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                knowledge_id.to_string(),
                u64_to_i64(version)?,
                i64::try_from(ordinal)
                    .map_err(|_| MemoryStoreError::InvalidInput("source count"))?,
                encode_source_type(source.source_type),
                source.source_id,
                source.source_sha256.as_bytes().as_slice(),
                source.provenance
            ],
        )?;
    }
    Ok(())
}

fn invalidate_source_in_transaction(
    transaction: &Transaction<'_>,
    request: &SourceDeletionRequest,
) -> Result<SourceDeletionReceipt, MemoryStoreError> {
    if let Some(existing) = load_source_deletion_receipt(transaction, request.operation_id)? {
        if source_deletion_request_matches_receipt(request, &existing) {
            return Ok(existing);
        }
        return Err(MemoryStoreError::StaleRevision);
    }
    if let Some(existing_operation_id) = transaction
        .query_row(
            "SELECT operation_id FROM source_deletion_tombstones
             WHERE owner_id = ?1 AND source_type = ?2 AND source_id = ?3
               AND source_sha256 = ?4",
            params![
                request.authorizing_owner_id.to_string(),
                encode_source_type(request.source_type),
                request.source_id,
                request.source_sha256.as_bytes().as_slice(),
            ],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    {
        return Err(MemoryStoreError::SourceAlreadyDeleted {
            operation_id: existing_operation_id,
        });
    }
    let (memory_rewritten, memory_deleted) = invalidate_memory_sources(transaction, request)?;
    let (knowledge_rewritten, knowledge_deleted) =
        invalidate_knowledge_sources(transaction, request)?;
    reconcile_noncurrent_topics(transaction)?;
    let mut receipt = SourceDeletionReceipt {
        operation_id: request.operation_id,
        authorizing_owner_id: request.authorizing_owner_id,
        source_type: request.source_type,
        source_id: request.source_id.clone(),
        source_sha256: request.source_sha256,
        occurred_at_ms: request.occurred_at_ms,
        memory_rewritten,
        memory_deleted,
        knowledge_rewritten,
        knowledge_deleted,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    receipt.integrity_sha256 = digest_source_deletion_receipt(&receipt)?;
    write_source_deletion_receipt(transaction, &receipt)?;
    Ok(receipt)
}

#[derive(Clone)]
struct ConversationPurgeMessage {
    message_id: MessageId,
    integrity_sha256: Sha256Digest,
}

struct ConversationPurgeTargets {
    messages: Vec<ConversationPurgeMessage>,
    attachment_ids: Vec<String>,
    branch_ids: Vec<String>,
    capsule_ids: Vec<String>,
    compaction_ids: Vec<String>,
    artifact_ids: Vec<String>,
    topic_ids: Vec<String>,
    evidence_gc_candidates: Vec<Sha256Digest>,
    source_set_sha256: Sha256Digest,
}

fn validate_conversation_deletion_request(
    request: &ConversationDeletionRequest,
) -> Result<(), MemoryStoreError> {
    if !request.operation_id.is_v7()
        || !request.authorizing_owner_id.is_v7()
        || !request.conversation_id.is_v7()
        || request.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("conversation deletion"));
    }
    Ok(())
}

fn conversation_deletion_request_matches_receipt(
    request: &ConversationDeletionRequest,
    receipt: &ConversationDeletionReceipt,
) -> bool {
    request.operation_id == receipt.operation_id
        && request.authorizing_owner_id == receipt.authorizing_owner_id
        && request.conversation_id == receipt.conversation_id
        && request.expected_conversation_sha256 == receipt.deleted_conversation_sha256
        && request.occurred_at_ms == receipt.occurred_at_ms
}

#[allow(clippy::too_many_lines)] // Keep the complete non-content purge manifest visibly ordered.
fn collect_conversation_purge_targets(
    transaction: &Transaction<'_>,
    request: &ConversationDeletionRequest,
) -> Result<ConversationPurgeTargets, MemoryStoreError> {
    let mut message_statement = transaction.prepare(
        "SELECT message_id, integrity_sha256 FROM messages
         WHERE conversation_id = ?1 ORDER BY seq DESC",
    )?;
    let messages = message_statement
        .query_map([request.conversation_id.to_string()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|(message_id, digest)| {
            Ok(ConversationPurgeMessage {
                message_id: parse_message_id(&message_id)?,
                integrity_sha256: decode_digest(&digest)?,
            })
        })
        .collect::<Result<Vec<_>, MemoryStoreError>>()?;
    drop(message_statement);
    let conversation_id = request.conversation_id.to_string();
    let branch_ids = collect_text_rows_with_identity(
        transaction,
        "SELECT branch_id FROM branches WHERE conversation_id = ?1 ORDER BY created_at_ms DESC",
        &conversation_id,
    )?;
    let capsule_ids = collect_text_rows_with_identity(
        transaction,
        "SELECT capsule_id FROM capsules WHERE conversation_id = ?1 ORDER BY version DESC",
        &conversation_id,
    )?;
    let compaction_ids = collect_text_rows_with_identity(
        transaction,
        "SELECT compaction_id FROM compaction_revisions WHERE conversation_id = ?1 ORDER BY version DESC",
        &conversation_id,
    )?;
    let topic_ids = collect_text_rows_with_identity(
        transaction,
        "SELECT DISTINCT topic_id FROM topic_observations WHERE conversation_id = ?1 ORDER BY topic_id",
        &conversation_id,
    )?;
    let attachment_ids = collect_text_rows_with_identity(
        transaction,
        "SELECT attachment_id FROM turn_attachments
         WHERE conversation_id = ?1 ORDER BY attachment_id",
        &conversation_id,
    )?;

    let message_ids = messages
        .iter()
        .map(|message| message.message_id.to_string())
        .collect::<BTreeSet<_>>();
    let capsule_set = capsule_ids.iter().cloned().collect::<BTreeSet<_>>();
    let compaction_set = compaction_ids.iter().cloned().collect::<BTreeSet<_>>();
    let all_artifact_ids = collect_text_rows(
        transaction,
        "SELECT artifact_id FROM working_context_artifacts ORDER BY artifact_id",
    )?;
    let mut artifact_ids = Vec::new();
    let mut evidence_gc_candidates = BTreeSet::new();
    for attachment_id in &attachment_ids {
        let attachment = load_turn_attachment(transaction, parse_attachment_id(attachment_id)?)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        evidence_gc_candidates.insert(attachment.object_sha256);
    }
    for artifact_text in all_artifact_ids {
        let artifact = load_working_context_artifact(
            transaction,
            parse_working_context_artifact_id(&artifact_text)?,
        )?;
        let sourced_from_conversation = artifact.sources.iter().any(|source| match source.domain {
            WorkingContextSourceDomain::Message => message_ids.contains(&source.source_id),
            WorkingContextSourceDomain::Compaction => compaction_set.contains(&source.source_id),
            WorkingContextSourceDomain::Capsule => capsule_set.contains(&source.source_id),
            WorkingContextSourceDomain::Evidence => false,
        });
        if artifact.scope.conversation_id == Some(request.conversation_id)
            || sourced_from_conversation
        {
            evidence_gc_candidates.insert(artifact.compressed_sha256);
            artifact_ids.push(artifact_text);
        }
    }

    let mut fingerprints = Vec::new();
    fingerprints.push(serde_json::json!({
        "domain": "conversation",
        "id": request.conversation_id,
        "sha256": request.expected_conversation_sha256,
    }));
    for message in &messages {
        fingerprints.push(serde_json::json!({
            "domain": "message",
            "id": message.message_id,
            "sha256": message.integrity_sha256,
        }));
    }
    for attachment_id in &attachment_ids {
        let attachment = load_turn_attachment(transaction, parse_attachment_id(attachment_id)?)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        fingerprints.push(serde_json::json!({
            "domain": "turn_attachment",
            "id": attachment.attachment_id,
            "sha256": attachment.integrity_sha256,
            "object_sha256": attachment.object_sha256,
        }));
    }
    for capsule_id in &capsule_ids {
        let capsule = load_capsule_by_id(transaction, parse_capsule_id(capsule_id)?)?;
        fingerprints.push(serde_json::json!({
            "domain": "capsule",
            "id": capsule.capsule_id,
            "sha256": capsule.integrity_sha256,
        }));
    }
    for compaction_id in &compaction_ids {
        let compaction =
            load_compaction_revision(transaction, parse_compaction_id(compaction_id)?)?;
        fingerprints.push(serde_json::json!({
            "domain": "compaction",
            "id": compaction.compaction_id,
            "sha256": compaction.integrity_sha256,
        }));
    }
    for artifact_id in &artifact_ids {
        let artifact = load_working_context_artifact(
            transaction,
            parse_working_context_artifact_id(artifact_id)?,
        )?;
        fingerprints.push(serde_json::json!({
            "domain": "working_context_artifact",
            "id": artifact.artifact_id,
            "sha256": artifact.integrity_sha256,
        }));
    }
    let source_set_sha256 = digest_json(&("conversation-purge-source-set-v1", fingerprints))?;
    Ok(ConversationPurgeTargets {
        messages,
        attachment_ids,
        branch_ids,
        capsule_ids,
        compaction_ids,
        artifact_ids,
        topic_ids,
        evidence_gc_candidates: evidence_gc_candidates.into_iter().collect(),
        source_set_sha256,
    })
}

fn purge_conversation_in_transaction(
    transaction: &Transaction<'_>,
    request: &ConversationDeletionRequest,
) -> Result<(ConversationDeletionCounts, Sha256Digest, Vec<Sha256Digest>), MemoryStoreError> {
    let targets = collect_conversation_purge_targets(transaction, request)?;
    let mut counts = ConversationDeletionCounts::default();
    invalidate_conversation_message_sources(transaction, request, &targets.messages, &mut counts)?;
    delete_conversation_scoped_heads(transaction, request, &mut counts)?;
    reconcile_noncurrent_topics(transaction)?;

    transaction.pragma_update(None, "defer_foreign_keys", true)?;
    transaction.execute_batch(DROP_CONVERSATION_PURGE_DELETE_GUARDS)?;
    counts.working_context_artifacts =
        purge_working_context_artifacts(transaction, &targets.artifact_ids)?;
    counts.retrieval_audits = delete_count(
        transaction,
        "DELETE FROM retrieval_audits WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    counts.compactions = purge_compactions(transaction, &targets.compaction_ids)?;
    counts.capsules = purge_capsules(transaction, &targets.capsule_ids)?;
    counts.topic_observations = delete_count(
        transaction,
        "DELETE FROM topic_observations WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    counts.curation_events = delete_count(
        transaction,
        "DELETE FROM curation_events WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    counts.topics_removed =
        repair_topics_after_conversation_purge(transaction, &targets.topic_ids)?;
    counts.turn_attachments = delete_count(
        transaction,
        "DELETE FROM turn_attachments WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    counts.external_context_exposures = delete_count(
        transaction,
        "DELETE FROM external_context_exposures WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    transaction.execute(
        "DELETE FROM curation_states WHERE conversation_id = ?1",
        [request.conversation_id.to_string()],
    )?;
    counts.dispositions = delete_count(
        transaction,
        "DELETE FROM dispositions WHERE inbox_entry_id IN (
             SELECT inbox_entry_id FROM inbox WHERE conversation_id = ?1
         )",
        &request.conversation_id.to_string(),
    )?;
    counts.time_contexts = delete_count(
        transaction,
        "DELETE FROM time_contexts WHERE message_id IN (
             SELECT message_id FROM messages WHERE conversation_id = ?1
         )",
        &request.conversation_id.to_string(),
    )?;
    counts.inbox_entries = delete_count(
        transaction,
        "DELETE FROM inbox WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    counts.messages = delete_count(
        transaction,
        "DELETE FROM messages WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    counts.branches = delete_count(
        transaction,
        "DELETE FROM branches WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    let conversations = delete_count(
        transaction,
        "DELETE FROM conversations WHERE conversation_id = ?1",
        &request.conversation_id.to_string(),
    )?;
    verify_conversation_purge_counts(conversations, &counts, &targets)?;
    transaction.execute_batch(RESTORE_CONVERSATION_PURGE_DELETE_GUARDS)?;
    let mut statement = transaction.prepare("PRAGMA foreign_key_check")?;
    if statement.query_map([], |_| Ok(()))?.count() != 0 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    drop(statement);
    Ok((
        counts,
        targets.source_set_sha256,
        targets.evidence_gc_candidates,
    ))
}

fn verify_conversation_purge_counts(
    conversations: u64,
    counts: &ConversationDeletionCounts,
    targets: &ConversationPurgeTargets,
) -> Result<(), MemoryStoreError> {
    let expected_attachments = u64::try_from(targets.attachment_ids.len())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("conversation attachment count"))?;
    let expected_messages = u64::try_from(targets.messages.len())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("conversation message count"))?;
    let expected_branches = u64::try_from(targets.branch_ids.len())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("conversation branch count"))?;
    if conversations != 1
        || counts.turn_attachments != expected_attachments
        || counts.messages != expected_messages
        || counts.branches != expected_branches
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn delete_count(
    transaction: &Transaction<'_>,
    sql: &str,
    identity: &str,
) -> Result<u64, MemoryStoreError> {
    u64::try_from(transaction.execute(sql, [identity])?)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("conversation deletion count"))
}

fn invalidate_conversation_message_sources(
    transaction: &Transaction<'_>,
    request: &ConversationDeletionRequest,
    messages: &[ConversationPurgeMessage],
    counts: &mut ConversationDeletionCounts,
) -> Result<(), MemoryStoreError> {
    for message in messages {
        let mut statement = transaction.prepare(
            "SELECT DISTINCT source_type FROM (
                 SELECT source_type FROM memory_sources
                  WHERE source_id = ?1 AND source_sha256 = ?2
                 UNION ALL
                 SELECT source_type FROM knowledge_sources
                  WHERE source_id = ?1 AND source_sha256 = ?2
             ) ORDER BY source_type",
        )?;
        let source_types = statement
            .query_map(
                params![
                    message.message_id.to_string(),
                    message.integrity_sha256.as_bytes().as_slice(),
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        for source_type in source_types {
            let source_type = decode_source_type(&source_type, 0)?;
            let already_deleted: bool = transaction.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM source_deletion_tombstones
                    WHERE owner_id = ?1 AND source_type = ?2 AND source_id = ?3
                      AND source_sha256 = ?4
                 )",
                params![
                    request.authorizing_owner_id.to_string(),
                    encode_source_type(source_type),
                    message.message_id.to_string(),
                    message.integrity_sha256.as_bytes().as_slice(),
                ],
                |row| row.get(0),
            )?;
            if already_deleted {
                continue;
            }
            let receipt = invalidate_source_in_transaction(
                transaction,
                &SourceDeletionRequest {
                    operation_id: EventId::new(),
                    authorizing_owner_id: request.authorizing_owner_id,
                    source_type,
                    source_id: message.message_id.to_string(),
                    source_sha256: message.integrity_sha256,
                    occurred_at_ms: request.occurred_at_ms,
                },
            )?;
            counts.source_memory_rewritten = counts
                .source_memory_rewritten
                .checked_add(receipt.memory_rewritten)
                .ok_or(MemoryStoreError::InvalidStoredValue(
                    "source memory rewritten",
                ))?;
            counts.source_memory_deleted = counts
                .source_memory_deleted
                .checked_add(receipt.memory_deleted)
                .ok_or(MemoryStoreError::InvalidStoredValue(
                    "source memory deleted",
                ))?;
            counts.source_knowledge_rewritten = counts
                .source_knowledge_rewritten
                .checked_add(receipt.knowledge_rewritten)
                .ok_or(MemoryStoreError::InvalidStoredValue(
                    "source knowledge rewritten",
                ))?;
            counts.source_knowledge_deleted = counts
                .source_knowledge_deleted
                .checked_add(receipt.knowledge_deleted)
                .ok_or(MemoryStoreError::InvalidStoredValue(
                    "source knowledge deleted",
                ))?;
        }
    }
    Ok(())
}

fn delete_conversation_scoped_heads(
    transaction: &Transaction<'_>,
    request: &ConversationDeletionRequest,
    counts: &mut ConversationDeletionCounts,
) -> Result<(), MemoryStoreError> {
    let mut memory_statement = transaction.prepare(
        "SELECT h.memory_id FROM memory_heads h
         JOIN memory_versions v
           ON v.memory_id = h.memory_id AND v.version = h.current_version
         WHERE v.owner_id = ?1 AND v.conversation_id = ?2
           AND h.lifecycle = 'current' ORDER BY h.memory_id",
    )?;
    let memory_ids = memory_statement
        .query_map(
            params![
                request.authorizing_owner_id.to_string(),
                request.conversation_id.to_string(),
            ],
            |row| row.get::<_, String>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    drop(memory_statement);
    for stable_id in memory_ids {
        let memory_id = parse_memory_id(&stable_id)?;
        let (version, prior_state) =
            memory_head(transaction, memory_id)?.ok_or(MemoryStoreError::IntegrityMismatch)?;
        let record = load_memory_version(transaction, memory_id, version)?;
        delete_memory_head(
            transaction,
            &stable_id,
            record,
            prior_state,
            request.occurred_at_ms,
        )?;
        counts.memory_heads_deleted = checked_count_increment(
            counts.memory_heads_deleted,
            "conversation memory heads deleted",
        )?;
    }

    let mut knowledge_statement = transaction.prepare(
        "SELECT h.knowledge_id FROM knowledge_heads h
         JOIN knowledge_versions v
           ON v.knowledge_id = h.knowledge_id AND v.version = h.current_version
         WHERE v.owner_id = ?1 AND v.conversation_id = ?2
           AND h.lifecycle = 'current' ORDER BY h.knowledge_id",
    )?;
    let knowledge_ids = knowledge_statement
        .query_map(
            params![
                request.authorizing_owner_id.to_string(),
                request.conversation_id.to_string(),
            ],
            |row| row.get::<_, String>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    drop(knowledge_statement);
    for stable_id in knowledge_ids {
        let knowledge_id = parse_knowledge_id(&stable_id)?;
        let (version, prior_state) = knowledge_head(transaction, knowledge_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let record = load_knowledge_version(transaction, knowledge_id, version)?;
        delete_knowledge_head(
            transaction,
            &stable_id,
            record,
            prior_state,
            request.occurred_at_ms,
        )?;
        counts.knowledge_heads_deleted = checked_count_increment(
            counts.knowledge_heads_deleted,
            "conversation knowledge heads deleted",
        )?;
    }
    Ok(())
}

fn purge_working_context_artifacts(
    transaction: &Transaction<'_>,
    artifact_ids: &[String],
) -> Result<u64, MemoryStoreError> {
    let mut deleted = 0_u64;
    for artifact_id in artifact_ids {
        transaction.execute(
            "DELETE FROM working_context_artifact_events WHERE artifact_id = ?1",
            [artifact_id],
        )?;
        transaction.execute(
            "DELETE FROM working_context_artifact_heads WHERE artifact_id = ?1",
            [artifact_id],
        )?;
        transaction.execute(
            "DELETE FROM working_context_artifact_sources WHERE artifact_id = ?1",
            [artifact_id],
        )?;
        if transaction.execute(
            "DELETE FROM working_context_artifacts WHERE artifact_id = ?1",
            [artifact_id],
        )? != 1
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        deleted = checked_count_increment(deleted, "working-context artifacts deleted")?;
    }
    Ok(deleted)
}

fn purge_compactions(
    transaction: &Transaction<'_>,
    compaction_ids: &[String],
) -> Result<u64, MemoryStoreError> {
    let mut deleted = 0_u64;
    for compaction_id in compaction_ids {
        transaction.execute(
            "DELETE FROM compaction_events WHERE compaction_id = ?1",
            [compaction_id],
        )?;
        transaction.execute(
            "DELETE FROM compaction_heads WHERE compaction_id = ?1",
            [compaction_id],
        )?;
        transaction.execute(
            "DELETE FROM compaction_blocks WHERE compaction_id = ?1",
            [compaction_id],
        )?;
        if transaction.execute(
            "DELETE FROM compaction_revisions WHERE compaction_id = ?1",
            [compaction_id],
        )? != 1
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        deleted = checked_count_increment(deleted, "compactions deleted")?;
    }
    Ok(deleted)
}

fn purge_capsules(
    transaction: &Transaction<'_>,
    capsule_ids: &[String],
) -> Result<u64, MemoryStoreError> {
    let mut deleted = 0_u64;
    for capsule_id in capsule_ids {
        transaction.execute(
            "DELETE FROM capsule_heads WHERE capsule_id = ?1",
            [capsule_id],
        )?;
        if transaction.execute("DELETE FROM capsules WHERE capsule_id = ?1", [capsule_id])? != 1 {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        deleted = checked_count_increment(deleted, "capsules deleted")?;
    }
    Ok(deleted)
}

fn repair_topics_after_conversation_purge(
    transaction: &Transaction<'_>,
    touched_topic_ids: &[String],
) -> Result<u64, MemoryStoreError> {
    let observations = audit_topic_observations(transaction)?;
    let mut grouped = BTreeMap::<String, Vec<&TopicObservationRecord>>::new();
    for observation in &observations {
        grouped
            .entry(observation.topic_id.to_string())
            .or_default()
            .push(observation);
    }
    let mut removed = 0_u64;
    for topic_text in touched_topic_ids {
        let Some(records) = grouped.get(topic_text) else {
            transaction.execute(
                "DELETE FROM topic_review_events WHERE topic_id = ?1",
                [topic_text],
            )?;
            if transaction.execute(
                "DELETE FROM memory_topics WHERE topic_id = ?1",
                [topic_text],
            )? != 1
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            removed = checked_count_increment(removed, "topics removed")?;
            continue;
        };
        let topic_id = parse_memory_topic_id(topic_text)?;
        let mut topic = load_memory_topic_projection(transaction, topic_id)?;
        let expected_digest = topic.integrity_sha256;
        topic.recurrence_count = u64::try_from(records.len())
            .map_err(|_| MemoryStoreError::InvalidStoredValue("topic recurrence"))?;
        topic.independent_conversation_count = u64::try_from(
            records
                .iter()
                .map(|record| record.conversation_id)
                .collect::<BTreeSet<_>>()
                .len(),
        )
        .map_err(|_| MemoryStoreError::InvalidStoredValue("topic conversations"))?;
        topic.created_at_ms = records
            .iter()
            .map(|record| record.observed_at_ms)
            .min()
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        topic.last_reinforced_at_ms = records
            .iter()
            .map(|record| record.observed_at_ms)
            .max()
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        topic.explicit_owner = topic_has_control_source(transaction, records)?;
        topic.integrity_sha256 = digest_memory_topic(&topic)?;
        write_memory_topic(transaction, &topic, Some(expected_digest))?;
    }
    reconcile_noncurrent_topics(transaction)?;
    Ok(removed)
}

fn digest_conversation_deletion_receipt(
    receipt: &ConversationDeletionReceipt,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "conversation-deletion-receipt-v1",
        receipt.operation_id,
        receipt.authorizing_owner_id,
        receipt.conversation_id,
        receipt.deleted_conversation_sha256,
        receipt.occurred_at_ms,
        &receipt.counts,
        receipt.purged_source_set_sha256,
        &receipt.evidence_gc_candidates,
        receipt.database_secure_delete,
        receipt.fts_secure_delete,
        receipt.vacuum_recommended,
    ))
}

fn load_conversation_deletion_receipt(
    connection: &Connection,
    operation_id: EventId,
) -> Result<Option<ConversationDeletionReceipt>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT owner_id, conversation_id, deleted_conversation_sha256,
                    occurred_at_ms, purged_source_set_sha256, record_json,
                    integrity_sha256
             FROM conversation_deletion_tombstones WHERE operation_id = ?1",
            [operation_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                ))
            },
        )
        .optional()?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    let receipt: ConversationDeletionReceipt = serde_json::from_str(&stored.5)?;
    let digest = decode_digest(&stored.6)?;
    if receipt.operation_id != operation_id
        || stored.0 != receipt.authorizing_owner_id.to_string()
        || stored.1 != receipt.conversation_id.to_string()
        || decode_digest(&stored.2)? != receipt.deleted_conversation_sha256
        || stored.3 != receipt.occurred_at_ms
        || decode_digest(&stored.4)? != receipt.purged_source_set_sha256
        || receipt.integrity_sha256 != digest
        || digest_conversation_deletion_receipt(&receipt)? != digest
        || !receipt.database_secure_delete
        || !receipt.fts_secure_delete
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(Some(receipt))
}

fn write_conversation_deletion_receipt(
    transaction: &Transaction<'_>,
    receipt: &ConversationDeletionReceipt,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO conversation_deletion_tombstones(
            operation_id, owner_id, conversation_id,
            deleted_conversation_sha256, occurred_at_ms,
            purged_source_set_sha256, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            receipt.operation_id.to_string(),
            receipt.authorizing_owner_id.to_string(),
            receipt.conversation_id.to_string(),
            receipt.deleted_conversation_sha256.as_bytes().as_slice(),
            receipt.occurred_at_ms,
            receipt.purged_source_set_sha256.as_bytes().as_slice(),
            checked_json(receipt)?,
            receipt.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_source_deletion_receipt(
    connection: &Connection,
    operation_id: EventId,
) -> Result<Option<SourceDeletionReceipt>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT owner_id, source_type, source_id, source_sha256,
                    occurred_at_ms, memory_rewritten, memory_deleted,
                    knowledge_rewritten, knowledge_deleted, record_json,
                    integrity_sha256
             FROM source_deletion_tombstones WHERE operation_id = ?1",
            [operation_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                ))
            },
        )
        .optional()?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    let receipt: SourceDeletionReceipt = serde_json::from_str(&stored.9)?;
    let digest = decode_digest(&stored.10)?;
    if receipt.operation_id != operation_id
        || stored.0 != receipt.authorizing_owner_id.to_string()
        || decode_source_type(&stored.1, 1)? != receipt.source_type
        || stored.2 != receipt.source_id
        || decode_digest(&stored.3)? != receipt.source_sha256
        || stored.4 != receipt.occurred_at_ms
        || i64_to_u64(stored.5, "memory rewritten")? != receipt.memory_rewritten
        || i64_to_u64(stored.6, "memory deleted")? != receipt.memory_deleted
        || i64_to_u64(stored.7, "knowledge rewritten")? != receipt.knowledge_rewritten
        || i64_to_u64(stored.8, "knowledge deleted")? != receipt.knowledge_deleted
        || receipt.integrity_sha256 != digest
        || digest_source_deletion_receipt(&receipt)? != digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(Some(receipt))
}

fn write_source_deletion_receipt(
    transaction: &Transaction<'_>,
    receipt: &SourceDeletionReceipt,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO source_deletion_tombstones(
            operation_id, owner_id, source_type, source_id, source_sha256,
            occurred_at_ms, memory_rewritten, memory_deleted,
            knowledge_rewritten, knowledge_deleted, record_json,
            integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            receipt.operation_id.to_string(),
            receipt.authorizing_owner_id.to_string(),
            encode_source_type(receipt.source_type),
            receipt.source_id,
            receipt.source_sha256.as_bytes().as_slice(),
            receipt.occurred_at_ms,
            u64_to_i64(receipt.memory_rewritten)?,
            u64_to_i64(receipt.memory_deleted)?,
            u64_to_i64(receipt.knowledge_rewritten)?,
            u64_to_i64(receipt.knowledge_deleted)?,
            checked_json(receipt)?,
            receipt.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn replace_knowledge_index(
    transaction: &Transaction<'_>,
    record: &KnowledgeRecord,
    prior_was_recallable: bool,
) -> Result<(), MemoryStoreError> {
    remove_search_index_row(
        transaction,
        "knowledge",
        &record.knowledge_id.to_string(),
        prior_was_recallable,
    )?;
    if record.state.is_recallable() {
        let stable_id = record.knowledge_id.to_string();
        let rowid: i64 = transaction.query_row(
            "INSERT INTO knowledge_fts_rows(stable_id) VALUES (?1) RETURNING fts_rowid",
            [&stable_id],
            |row| row.get(0),
        )?;
        let scope_partition = fts_partition_token(&record.scope, &record.applicability)?;
        let changed = transaction.execute(
            "INSERT INTO knowledge_fts(rowid, stable_id, version, scope_partition, content)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rowid,
                stable_id,
                record.version.to_string(),
                scope_partition,
                record.content
            ],
        )?;
        if changed != 1 {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn append_knowledge_event(
    transaction: &Transaction<'_>,
    event_id: EventId,
    record: &KnowledgeRecord,
    event_kind: &str,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let payload = checked_json(&serde_json::json!({
        "authority": record.authority,
        "integrity_sha256": record.integrity_sha256,
        "state": record.state,
        "version": record.version
    }))?;
    transaction.execute(
        "INSERT INTO knowledge_events(
            event_id, knowledge_id, version, event_kind, occurred_at_ms, payload_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            event_id.to_string(),
            record.knowledge_id.to_string(),
            u64_to_i64(record.version)?,
            event_kind,
            occurred_at_ms,
            payload
        ],
    )?;
    Ok(())
}

fn supersede_other_knowledge(
    transaction: &Transaction<'_>,
    superseded: KnowledgeRevisionRef,
    replacement: &KnowledgeRecord,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    if superseded.knowledge_id == replacement.knowledge_id {
        return Err(MemoryStoreError::InvalidInput("self supersession"));
    }
    let Some((version, state)) = knowledge_head(transaction, superseded.knowledge_id)? else {
        return Err(MemoryStoreError::NotFound);
    };
    if state.lifecycle != MemoryLifecycle::Current {
        return Err(MemoryStoreError::StaleRevision);
    }
    let superseded_record = load_knowledge_version(transaction, superseded.knowledge_id, version)?;
    if version != superseded.version
        || superseded_record.integrity_sha256 != superseded.integrity_sha256
        || superseded_record.scope != replacement.scope
        || !same_claim_namespace(&superseded_record.applicability, &replacement.applicability)
    {
        return Err(MemoryStoreError::InvalidInput(
            "cross-scope knowledge supersession",
        ));
    }
    let changed = transaction.execute(
        "UPDATE knowledge_heads
         SET admission = 'candidate', lifecycle = 'superseded', updated_at_ms = ?6
         WHERE knowledge_id = ?1 AND current_version = ?2
           AND admission = ?3 AND verification = ?4 AND lifecycle = ?5",
        params![
            superseded.knowledge_id.to_string(),
            u64_to_i64(version)?,
            encode_admission(state.admission),
            encode_verification(state.verification),
            encode_lifecycle(state.lifecycle),
            occurred_at_ms
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    remove_search_index_row(
        transaction,
        "knowledge",
        &superseded.knowledge_id.to_string(),
        state.is_recallable(),
    )?;
    let mut record = superseded_record;
    record.state = MemoryState {
        admission: MemoryAdmission::Candidate,
        verification: state.verification,
        lifecycle: MemoryLifecycle::Superseded,
    };
    append_knowledge_event(
        transaction,
        EventId::new(),
        &record,
        "knowledge.superseded",
        occurred_at_ms,
    )
}

fn same_claim_namespace(left: &ClaimApplicability, right: &ClaimApplicability) -> bool {
    left.task_id == right.task_id && left.branch_id == right.branch_id
}

fn source_deletion_request_matches_receipt(
    request: &SourceDeletionRequest,
    receipt: &SourceDeletionReceipt,
) -> bool {
    request.operation_id == receipt.operation_id
        && request.authorizing_owner_id == receipt.authorizing_owner_id
        && request.source_type == receipt.source_type
        && request.source_id == receipt.source_id
        && request.source_sha256 == receipt.source_sha256
        && request.occurred_at_ms == receipt.occurred_at_ms
}

fn retained_sources_after_deletion(
    sources: &[RecordSource],
    request: &SourceDeletionRequest,
) -> Vec<RecordSource> {
    sources
        .iter()
        .filter(|source| {
            source.source_type != request.source_type
                || source.source_id != request.source_id
                || source.source_sha256 != request.source_sha256
        })
        .cloned()
        .collect()
}

fn retained_memory_sources_after_deletion(
    connection: &Connection,
    record: &MemoryRecord,
    request: &SourceDeletionRequest,
) -> Result<Vec<RecordSource>, MemoryStoreError> {
    let mut retained = retained_sources_after_deletion(&record.sources, request)
        .into_iter()
        .filter_map(
            |source| match source_is_deleted(connection, record.scope.owner_id, &source) {
                Ok(false) => Some(Ok(source)),
                Ok(true) => None,
                Err(error) => Some(Err(error)),
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    if retained.is_empty() && record.authority == MemoryAuthority::ModelProposal {
        let claim_digest = normalized_claim_digest(&record.content)?;
        let mut topic_statement = connection.prepare(
            "SELECT topic_id FROM memory_topics
             WHERE current_memory_id = ?1 OR pending_memory_id = ?1
             ORDER BY topic_id",
        )?;
        let topic_ids = topic_statement
            .query_map([record.memory_id.to_string()], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(topic_statement);
        for topic_text in topic_ids {
            let topic_id = parse_memory_topic_id(&topic_text)?;
            let mut observation_statement = connection.prepare(
                "SELECT record_json, integrity_sha256 FROM topic_observations
                 WHERE topic_id = ?1 ORDER BY observation_seq",
            )?;
            let observations = observation_statement
                .query_map([topic_id.to_string()], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(observation_statement);
            for (record_json, stored_digest) in observations {
                let observation: TopicObservationRecord = serde_json::from_str(&record_json)?;
                let stored_digest = decode_digest(&stored_digest)?;
                if observation.topic_id != topic_id
                    || observation.integrity_sha256 != stored_digest
                    || digest_topic_observation(&observation)? != stored_digest
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                if observation.normalized_content_sha256 != claim_digest {
                    continue;
                }
                for source in &observation.sources {
                    if source.source_type == request.source_type
                        && source.source_id == request.source_id
                        && source.source_sha256 == request.source_sha256
                        || source_is_deleted(connection, record.scope.owner_id, source)?
                    {
                        continue;
                    }
                    verify_curated_support_source(
                        connection,
                        record.scope.owner_id,
                        &observation,
                        source,
                    )?;
                    retained.push(source.clone());
                    validate_sources(&retained)?;
                    return Ok(retained);
                }
            }
        }
    }
    validate_sources(&retained)?;
    Ok(retained)
}

fn verify_curated_support_source(
    connection: &Connection,
    owner_id: OwnerId,
    observation: &TopicObservationRecord,
    source: &RecordSource,
) -> Result<(), MemoryStoreError> {
    if source.source_type != SourceType::OwnerMessage {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let message = load_message(connection, parse_message_id(&source.source_id)?)?;
    let source_owner: String = connection.query_row(
        "SELECT owner_id FROM conversations WHERE conversation_id = ?1",
        [message.conversation_id.to_string()],
        |row| row.get(0),
    )?;
    if message.role != MessageRole::Owner
        || message.conversation_id != observation.conversation_id
        || message.integrity_sha256 != source.source_sha256
        || source_owner != owner_id.to_string()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    validate_source(source)
}

fn source_is_deleted(
    connection: &Connection,
    owner_id: OwnerId,
    source: &RecordSource,
) -> Result<bool, MemoryStoreError> {
    connection
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM source_deletion_tombstones
                WHERE owner_id = ?1 AND source_type = ?2 AND source_id = ?3
                  AND source_sha256 = ?4
             )",
            params![
                owner_id.to_string(),
                encode_source_type(source.source_type),
                source.source_id,
                source.source_sha256.as_bytes().as_slice(),
            ],
            |row| row.get(0),
        )
        .map_err(MemoryStoreError::from)
}

fn checked_count_increment(value: u64, name: &'static str) -> Result<u64, MemoryStoreError> {
    value
        .checked_add(1)
        .ok_or(MemoryStoreError::InvalidStoredValue(name))
}

fn delete_memory_head(
    transaction: &Transaction<'_>,
    stable_id: &str,
    mut record: MemoryRecord,
    prior_state: MemoryState,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let new_state = MemoryState {
        admission: MemoryAdmission::Candidate,
        verification: prior_state.verification,
        lifecycle: MemoryLifecycle::Deleted,
    };
    transition_head_state(
        transaction,
        "memory",
        stable_id,
        record.version,
        prior_state,
        new_state,
        occurred_at_ms,
    )?;
    remove_search_index_row(
        transaction,
        "memory",
        stable_id,
        prior_state.is_recallable(),
    )?;
    record.state = new_state;
    append_memory_event(
        transaction,
        EventId::new(),
        &record,
        "memory.deleted",
        occurred_at_ms,
    )
}

fn delete_knowledge_head(
    transaction: &Transaction<'_>,
    stable_id: &str,
    mut record: KnowledgeRecord,
    prior_state: MemoryState,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let new_state = MemoryState {
        admission: MemoryAdmission::Candidate,
        verification: prior_state.verification,
        lifecycle: MemoryLifecycle::Deleted,
    };
    transition_head_state(
        transaction,
        "knowledge",
        stable_id,
        record.version,
        prior_state,
        new_state,
        occurred_at_ms,
    )?;
    remove_search_index_row(
        transaction,
        "knowledge",
        stable_id,
        prior_state.is_recallable(),
    )?;
    record.state = new_state;
    append_knowledge_event(
        transaction,
        EventId::new(),
        &record,
        "knowledge.deleted",
        occurred_at_ms,
    )
}

fn rewrite_memory_sources(
    transaction: &Transaction<'_>,
    mut record: MemoryRecord,
    prior_state: MemoryState,
    sources: Vec<RecordSource>,
    occurred_at_ms: i64,
) -> Result<MemoryRecord, MemoryStoreError> {
    if sources.is_empty() || sources == record.sources {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let event_kind = if sources.len() < record.sources.len()
        && sources.iter().all(|source| record.sources.contains(source))
    {
        "memory.sources-reduced"
    } else if record.authority == MemoryAuthority::ModelProposal {
        "memory.sources-rebound"
    } else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let prior_reference = memory_revision_ref(&record);
    let prior_version = record.version;
    record.version = record
        .version
        .checked_add(1)
        .ok_or(MemoryStoreError::InvalidStoredValue("memory version"))?;
    record.sources = sources;
    record.state = prior_state;
    record.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    record.integrity_sha256 = digest_memory_record(&record)?;
    write_memory_version(transaction, &record)?;
    insert_memory_sources(
        transaction,
        record.memory_id,
        record.version,
        &record.sources,
    )?;
    let changed = transaction.execute(
        "UPDATE memory_heads
         SET current_version = ?2, admission = ?3, verification = ?4,
             lifecycle = ?5, updated_at_ms = ?6
         WHERE memory_id = ?1 AND current_version = ?7
           AND admission = ?8 AND verification = ?9 AND lifecycle = ?10",
        params![
            record.memory_id.to_string(),
            u64_to_i64(record.version)?,
            encode_admission(record.state.admission),
            encode_verification(record.state.verification),
            encode_lifecycle(record.state.lifecycle),
            occurred_at_ms,
            u64_to_i64(prior_version)?,
            encode_admission(prior_state.admission),
            encode_verification(prior_state.verification),
            encode_lifecycle(prior_state.lifecycle),
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    replace_memory_index(transaction, &record, prior_state.is_recallable())?;
    append_memory_event(
        transaction,
        EventId::new(),
        &record,
        event_kind,
        occurred_at_ms,
    )?;
    rebind_topic_memory_revision(transaction, prior_reference, memory_revision_ref(&record))?;
    Ok(record)
}

fn rewrite_knowledge_sources(
    transaction: &Transaction<'_>,
    mut record: KnowledgeRecord,
    prior_state: MemoryState,
    sources: Vec<RecordSource>,
    occurred_at_ms: i64,
) -> Result<KnowledgeRecord, MemoryStoreError> {
    if sources.is_empty() || sources.len() >= record.sources.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let prior_version = record.version;
    record.version = record
        .version
        .checked_add(1)
        .ok_or(MemoryStoreError::InvalidStoredValue("knowledge version"))?;
    record.sources = sources;
    record.state = prior_state;
    record.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    record.integrity_sha256 = digest_knowledge_record(&record)?;
    let record_json = checked_json(&record)?;
    transaction.execute(
        "INSERT INTO knowledge_versions(
            knowledge_id, version, owner_id, profile_id, project_id,
            conversation_id, task_id, branch_id, workspace_revision,
            kind, content, created_at_ms, observed_at_ms, valid_from_ms,
            valid_until_ms, expires_at_ms, delete_with_sources,
            record_json, integrity_sha256
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
            ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
         )",
        params![
            record.knowledge_id.to_string(),
            u64_to_i64(record.version)?,
            record.scope.owner_id.to_string(),
            record.scope.profile_id.map(|value| value.to_string()),
            record.scope.project_id.map(|value| value.to_string()),
            record.scope.conversation_id.map(|value| value.to_string()),
            record.applicability.task_id.map(|value| value.to_string()),
            record
                .applicability
                .branch_id
                .map(|value| value.to_string()),
            record.applicability.workspace_revision,
            encode_memory_kind(record.kind),
            record.content,
            record.created_at_ms,
            record.observed_at_ms,
            record.valid_from_ms,
            record.valid_until_ms,
            record.retention.expires_at_ms,
            bool_to_i64(record.retention.delete_when_all_sources_deleted),
            record_json,
            record.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    insert_knowledge_sources(
        transaction,
        record.knowledge_id,
        record.version,
        &record.sources,
    )?;
    let changed = transaction.execute(
        "UPDATE knowledge_heads
         SET current_version = ?2, admission = ?3, verification = ?4,
             lifecycle = ?5, updated_at_ms = ?6
         WHERE knowledge_id = ?1 AND current_version = ?7
           AND admission = ?8 AND verification = ?9 AND lifecycle = ?10",
        params![
            record.knowledge_id.to_string(),
            u64_to_i64(record.version)?,
            encode_admission(record.state.admission),
            encode_verification(record.state.verification),
            encode_lifecycle(record.state.lifecycle),
            occurred_at_ms,
            u64_to_i64(prior_version)?,
            encode_admission(prior_state.admission),
            encode_verification(prior_state.verification),
            encode_lifecycle(prior_state.lifecycle),
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    replace_knowledge_index(transaction, &record, prior_state.is_recallable())?;
    append_knowledge_event(
        transaction,
        EventId::new(),
        &record,
        "knowledge.sources-reduced",
        occurred_at_ms,
    )?;
    Ok(record)
}

fn rebind_topic_memory_revision(
    transaction: &Transaction<'_>,
    prior: MemoryRevisionRef,
    replacement: MemoryRevisionRef,
) -> Result<u64, MemoryStoreError> {
    let mut statement = transaction.prepare(
        "SELECT topic_id FROM memory_topics
         WHERE (current_memory_id = ?1 AND current_memory_version = ?2
                AND current_memory_sha256 = ?3)
            OR (pending_memory_id = ?1 AND pending_memory_version = ?2
                AND pending_memory_sha256 = ?3)
         ORDER BY topic_id",
    )?;
    let topic_ids = statement
        .query_map(
            params![
                prior.memory_id.to_string(),
                u64_to_i64(prior.version)?,
                prior.integrity_sha256.as_bytes().as_slice(),
            ],
            |row| row.get::<_, String>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    for topic_text in &topic_ids {
        let mut topic =
            load_memory_topic_projection(transaction, parse_memory_topic_id(topic_text)?)?;
        let expected_digest = topic.integrity_sha256;
        if topic.current_memory == prior {
            topic.current_memory = replacement;
        }
        if topic.pending_memory == Some(prior) {
            topic.pending_memory = Some(replacement);
        }
        topic.integrity_sha256 = digest_memory_topic(&topic)?;
        write_memory_topic(transaction, &topic, Some(expected_digest))?;
    }
    u64::try_from(topic_ids.len())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("topic rebind count"))
}

fn selected_ids(
    connection: &Connection,
    sql: &str,
    owner_id: OwnerId,
    source_type: SourceType,
    source_id: &str,
    source_sha256: Sha256Digest,
) -> Result<Vec<String>, MemoryStoreError> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map(
        params![
            owner_id.to_string(),
            encode_source_type(source_type),
            source_id,
            source_sha256.as_bytes().as_slice()
        ],
        |row| row.get(0),
    )?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn invalidate_memory_sources(
    transaction: &Transaction<'_>,
    request: &SourceDeletionRequest,
) -> Result<(u64, u64), MemoryStoreError> {
    let memory_ids = selected_ids(
        transaction,
        "SELECT DISTINCT h.memory_id
         FROM memory_heads h
         JOIN memory_versions v
           ON v.memory_id = h.memory_id AND v.version = h.current_version
         JOIN memory_sources s
           ON s.memory_id = h.memory_id AND s.version = h.current_version
         WHERE v.owner_id = ?1 AND s.source_type = ?2 AND s.source_id = ?3
           AND s.source_sha256 = ?4 AND h.lifecycle = 'current'",
        request.authorizing_owner_id,
        request.source_type,
        &request.source_id,
        request.source_sha256,
    )?;
    let mut rewritten = 0_u64;
    let mut deleted = 0_u64;
    for stable_id in &memory_ids {
        let memory_id = parse_memory_id(stable_id)?;
        let (version, prior_state) =
            memory_head(transaction, memory_id)?.ok_or(MemoryStoreError::NotFound)?;
        let record = load_memory_version(transaction, memory_id, version)?;
        let remaining = retained_memory_sources_after_deletion(transaction, &record, request)?;
        if remaining.is_empty() {
            delete_memory_head(
                transaction,
                stable_id,
                record,
                prior_state,
                request.occurred_at_ms,
            )?;
            deleted = checked_count_increment(deleted, "memory deleted")?;
        } else {
            rewrite_memory_sources(
                transaction,
                record,
                prior_state,
                remaining,
                request.occurred_at_ms,
            )?;
            rewritten = checked_count_increment(rewritten, "memory rewritten")?;
        }
    }
    Ok((rewritten, deleted))
}

fn invalidate_knowledge_sources(
    transaction: &Transaction<'_>,
    request: &SourceDeletionRequest,
) -> Result<(u64, u64), MemoryStoreError> {
    let knowledge_ids = selected_ids(
        transaction,
        "SELECT DISTINCT h.knowledge_id
         FROM knowledge_heads h
         JOIN knowledge_versions v
           ON v.knowledge_id = h.knowledge_id AND v.version = h.current_version
         JOIN knowledge_sources s
           ON s.knowledge_id = h.knowledge_id AND s.version = h.current_version
         WHERE v.owner_id = ?1 AND s.source_type = ?2 AND s.source_id = ?3
           AND s.source_sha256 = ?4 AND h.lifecycle = 'current'",
        request.authorizing_owner_id,
        request.source_type,
        &request.source_id,
        request.source_sha256,
    )?;
    let mut rewritten = 0_u64;
    let mut deleted = 0_u64;
    for stable_id in &knowledge_ids {
        let knowledge_id = parse_knowledge_id(stable_id)?;
        let (version, prior_state) =
            knowledge_head(transaction, knowledge_id)?.ok_or(MemoryStoreError::NotFound)?;
        let record = load_knowledge_version(transaction, knowledge_id, version)?;
        let remaining = retained_sources_after_deletion(&record.sources, request);
        if remaining.is_empty() {
            delete_knowledge_head(
                transaction,
                stable_id,
                record,
                prior_state,
                request.occurred_at_ms,
            )?;
            deleted = checked_count_increment(deleted, "knowledge deleted")?;
        } else {
            rewrite_knowledge_sources(
                transaction,
                record,
                prior_state,
                remaining,
                request.occurred_at_ms,
            )?;
            rewritten = checked_count_increment(rewritten, "knowledge rewritten")?;
        }
    }
    Ok((rewritten, deleted))
}

fn expire_memory(transaction: &Transaction<'_>, at_ms: i64) -> Result<u64, MemoryStoreError> {
    let mut statement = transaction.prepare(
        "SELECT h.memory_id, h.current_version FROM memory_heads h
         JOIN memory_versions v
           ON v.memory_id = h.memory_id AND v.version = h.current_version
         WHERE h.lifecycle = 'current'
           AND ((v.valid_until_ms IS NOT NULL AND v.valid_until_ms <= ?1)
             OR (v.expires_at_ms IS NOT NULL AND v.expires_at_ms <= ?1))",
    )?;
    let records = statement
        .query_map([at_ms], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    for (stable_id, version) in &records {
        let memory_id = parse_memory_id(stable_id)?;
        let (_, prior_state) =
            memory_head(transaction, memory_id)?.ok_or(MemoryStoreError::NotFound)?;
        let new_state = MemoryState {
            admission: MemoryAdmission::Candidate,
            verification: prior_state.verification,
            lifecycle: MemoryLifecycle::Expired,
        };
        transition_head_state(
            transaction,
            "memory",
            stable_id,
            u64::try_from(*version)
                .map_err(|_| MemoryStoreError::InvalidStoredValue("memory version"))?,
            prior_state,
            new_state,
            at_ms,
        )?;
        remove_search_index_row(
            transaction,
            "memory",
            stable_id,
            prior_state.is_recallable(),
        )?;
        let mut record = load_memory_version(
            transaction,
            memory_id,
            u64::try_from(*version)
                .map_err(|_| MemoryStoreError::InvalidStoredValue("memory version"))?,
        )?;
        record.state = new_state;
        append_memory_event(
            transaction,
            EventId::new(),
            &record,
            "memory.expired",
            at_ms,
        )?;
    }
    u64::try_from(records.len()).map_err(|_| MemoryStoreError::InvalidStoredValue("expiry count"))
}

fn expire_automatic_topics(
    transaction: &Transaction<'_>,
    at_ms: i64,
    candidate_ttl_ms: u64,
) -> Result<u64, MemoryStoreError> {
    let ttl_ms = i64::try_from(candidate_ttl_ms)
        .map_err(|_| MemoryStoreError::InvalidInput("curation policy"))?;
    let Some(cutoff_ms) = at_ms.checked_sub(ttl_ms) else {
        return Ok(0);
    };
    let topic_ids = collect_text_rows(
        transaction,
        "SELECT topic_id FROM memory_topics
         WHERE lifecycle = 'current' ORDER BY topic_id",
    )?;
    let mut changed = 0_u64;
    for topic_text in topic_ids {
        let mut topic = load_memory_topic(transaction, parse_memory_topic_id(&topic_text)?)?;
        let expected_digest = topic.integrity_sha256;
        if expire_pending_topic_candidate(transaction, &mut topic, cutoff_ms, at_ms)?
            || expire_weak_topic_candidate(transaction, &mut topic, cutoff_ms, at_ms)?
        {
            topic.integrity_sha256 = digest_memory_topic(&topic)?;
            write_memory_topic(transaction, &topic, Some(expected_digest))?;
            changed = changed
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidStoredValue("topic expiry count"))?;
        }
    }
    Ok(changed)
}

fn reconcile_noncurrent_topics(transaction: &Transaction<'_>) -> Result<u64, MemoryStoreError> {
    let topic_ids = collect_text_rows(
        transaction,
        "SELECT topic_id FROM memory_topics ORDER BY topic_id",
    )?;
    let mut changed = 0_u64;
    for topic_text in topic_ids {
        let topic_id = parse_memory_topic_id(&topic_text)?;
        let mut topic = load_memory_topic_projection(transaction, topic_id)?;
        let expected_digest = topic.integrity_sha256;
        let current = current_memory_for_reference(transaction, topic.current_memory)?;
        let pending = topic
            .pending_memory
            .map(|reference| current_memory_for_reference(transaction, reference))
            .transpose()?;
        let prior = (topic.current_memory, topic.pending_memory, topic.lifecycle);
        if current.state.lifecycle == MemoryLifecycle::Current {
            topic.lifecycle = MemoryLifecycle::Current;
            if pending
                .as_ref()
                .is_some_and(|record| record.state.lifecycle != MemoryLifecycle::Current)
            {
                topic.pending_memory = None;
            }
        } else if let (Some(pending_ref), Some(pending_record)) =
            (topic.pending_memory, pending.as_ref())
        {
            if pending_record.state.lifecycle == MemoryLifecycle::Current {
                topic.current_memory = pending_ref;
                topic.pending_memory = None;
                topic.lifecycle = MemoryLifecycle::Current;
            } else {
                topic.pending_memory = None;
                topic.lifecycle = current.state.lifecycle;
            }
        } else {
            topic.lifecycle = current.state.lifecycle;
        }
        let next = (topic.current_memory, topic.pending_memory, topic.lifecycle);
        if next != prior {
            topic.integrity_sha256 = digest_memory_topic(&topic)?;
            write_memory_topic(transaction, &topic, Some(expected_digest))?;
            changed = changed
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidStoredValue(
                    "topic reconciliation count",
                ))?;
        }
    }
    Ok(changed)
}

fn expire_pending_topic_candidate(
    transaction: &Transaction<'_>,
    topic: &mut MemoryTopic,
    cutoff_ms: i64,
    at_ms: i64,
) -> Result<bool, MemoryStoreError> {
    let Some(pending) = topic.pending_memory else {
        return Ok(false);
    };
    let record = current_memory_for_reference(transaction, pending)?;
    if record.state != MemoryState::MODEL_CANDIDATE || record.observed_at_ms > cutoff_ms {
        return Ok(false);
    }
    transition_curated_memory(
        transaction,
        pending,
        MemoryState {
            admission: MemoryAdmission::Candidate,
            verification: MemoryVerification::Hypothesis,
            lifecycle: MemoryLifecycle::Expired,
        },
        at_ms,
        EventId::new(),
    )?;
    topic.pending_memory = None;
    Ok(true)
}

fn expire_weak_topic_candidate(
    transaction: &Transaction<'_>,
    topic: &mut MemoryTopic,
    cutoff_ms: i64,
    at_ms: i64,
) -> Result<bool, MemoryStoreError> {
    if topic.pending_memory.is_some()
        || topic.explicit_owner
        || topic.last_reinforced_at_ms > cutoff_ms
    {
        return Ok(false);
    }
    let current = current_memory_for_reference(transaction, topic.current_memory)?;
    if current.state != MemoryState::MODEL_CANDIDATE {
        return Ok(false);
    }
    transition_curated_memory(
        transaction,
        topic.current_memory,
        MemoryState {
            admission: MemoryAdmission::Candidate,
            verification: MemoryVerification::Hypothesis,
            lifecycle: MemoryLifecycle::Expired,
        },
        at_ms,
        EventId::new(),
    )?;
    topic.lifecycle = MemoryLifecycle::Expired;
    Ok(true)
}

fn expire_knowledge(transaction: &Transaction<'_>, at_ms: i64) -> Result<u64, MemoryStoreError> {
    let mut statement = transaction.prepare(
        "SELECT h.knowledge_id, h.current_version FROM knowledge_heads h
         JOIN knowledge_versions v
           ON v.knowledge_id = h.knowledge_id AND v.version = h.current_version
         WHERE h.lifecycle = 'current'
           AND ((v.valid_until_ms IS NOT NULL AND v.valid_until_ms <= ?1)
             OR (v.expires_at_ms IS NOT NULL AND v.expires_at_ms <= ?1))",
    )?;
    let records = statement
        .query_map([at_ms], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    for (stable_id, version) in &records {
        let knowledge_id = parse_knowledge_id(stable_id)?;
        let (_, prior_state) =
            knowledge_head(transaction, knowledge_id)?.ok_or(MemoryStoreError::NotFound)?;
        let new_state = MemoryState {
            admission: MemoryAdmission::Candidate,
            verification: prior_state.verification,
            lifecycle: MemoryLifecycle::Expired,
        };
        transition_head_state(
            transaction,
            "knowledge",
            stable_id,
            u64::try_from(*version)
                .map_err(|_| MemoryStoreError::InvalidStoredValue("knowledge version"))?,
            prior_state,
            new_state,
            at_ms,
        )?;
        remove_search_index_row(
            transaction,
            "knowledge",
            stable_id,
            prior_state.is_recallable(),
        )?;
        let mut record = load_knowledge_version(
            transaction,
            knowledge_id,
            u64::try_from(*version)
                .map_err(|_| MemoryStoreError::InvalidStoredValue("knowledge version"))?,
        )?;
        record.state = new_state;
        append_knowledge_event(
            transaction,
            EventId::new(),
            &record,
            "knowledge.expired",
            at_ms,
        )?;
    }
    u64::try_from(records.len()).map_err(|_| MemoryStoreError::InvalidStoredValue("expiry count"))
}

impl MemoryStore {
    /// Build a small, content-free topic index for standing model context.
    ///
    /// Scope, applicability, lifecycle, time, and recall controls are applied
    /// in `SQLite` before ranking. The returned text contains only restricted
    /// topic keys and exact version/digest handles; claim content and evidence
    /// remain available only through [`Self::retrieve_hot_topic_detail`].
    ///
    /// # Errors
    ///
    /// Fails for invalid scope or bounds, corrupt topic/memory projections, an
    /// inconsistent derivation chain, integer overflow, or a database error.
    pub fn build_hot_topic_manifest(
        &mut self,
        request: &HotTopicManifestRequest,
    ) -> Result<HotTopicManifest, MemoryStoreError> {
        validate_hot_topic_manifest_request(request)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let (candidate_entry_count, candidates) = if memory_recall_enabled(
            &transaction,
            request.scope.owner_id,
            request.scope.profile_id,
        )? {
            hot_topic_candidates(&transaction, request)?
        } else {
            (0, Vec::new())
        };
        let manifest = assemble_hot_topic_manifest(request, candidate_entry_count, candidates)?;
        transaction.commit()?;
        Ok(manifest)
    }

    /// Resolve one exact entry from a controller-built hot-topic manifest.
    ///
    /// A changed topic, memory head, recall control, scope, applicability,
    /// validity window, or derivation ancestor returns no detail. Corrupt
    /// controller state still fails closed as an integrity error.
    ///
    /// # Errors
    ///
    /// Fails for a malformed/tampered manifest, an entry not present in that
    /// manifest, corrupt durable state, or a database error.
    pub fn retrieve_hot_topic_detail(
        &mut self,
        manifest: &HotTopicManifest,
        entry: &HotTopicManifestEntry,
    ) -> Result<Option<RetrievalHit>, MemoryStoreError> {
        verify_hot_topic_manifest(manifest)?;
        if !manifest.entries.contains(entry) {
            return Err(MemoryStoreError::InvalidInput("hot topic manifest entry"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        if !memory_recall_enabled(
            &transaction,
            manifest.scope.owner_id,
            manifest.scope.profile_id,
        )? {
            transaction.commit()?;
            return Ok(None);
        }
        let topic = match load_memory_topic(&transaction, entry.topic_id) {
            Ok(topic) => topic,
            Err(MemoryStoreError::NotFound) => {
                transaction.commit()?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let mut memory = current_topic_memory(&transaction, &topic)?;
        let exact_entry = hot_topic_manifest_entry(&topic, &memory, manifest);
        if &exact_entry != entry
            || !memory.state.is_recallable()
            || !scope_allows_memory(&manifest.scope, &manifest.applicability, &memory)
            || !memory_is_applicable(&memory, manifest.applicable_at_ms)
            || !memory_derivation_is_current(&transaction, &memory, 0)?
        {
            transaction.commit()?;
            return Ok(None);
        }
        memory.state = memory_head(&transaction, memory.memory_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?
            .1;
        let hit = memory_hit(memory, 0, &manifest.scope, &manifest.applicability);
        transaction.commit()?;
        Ok(Some(hit))
    }

    /// Retrieve a bounded, scope-checked mixture of memory and New Knowledge.
    ///
    /// Only current, recallable, non-disputed, temporally applicable records are returned.
    /// Every hit includes exact provenance and remains advisory.
    ///
    /// # Errors
    ///
    /// Fails for invalid scope/bounds, an empty normalized query, malformed or
    /// corrupt stored records, and `SQLite` search errors.
    pub fn retrieve(&self, query: &RetrievalQuery) -> Result<Vec<RetrievalHit>, MemoryStoreError> {
        Self::retrieve_with_connection(&self.connection, query, None)
    }

    /// Retrieve one controller-admitted advisory plane without allowing other
    /// memory scopes or kinds to crowd its bounded result set.
    ///
    /// # Errors
    ///
    /// Rejects controller-exact/raw planes, inconsistent domain flags, and the
    /// ordinary retrieval validation, scope, integrity, or database errors.
    pub fn retrieve_plane(
        &self,
        query: &RetrievalQuery,
        plane: MemoryPlane,
    ) -> Result<Vec<RetrievalHit>, MemoryStoreError> {
        if !plane.searchable()
            || plane == MemoryPlane::NewKnowledge && query.include_memory
            || plane != MemoryPlane::NewKnowledge && query.include_new_knowledge
            || plane == MemoryPlane::NewKnowledge && !query.include_new_knowledge
            || plane != MemoryPlane::NewKnowledge && !query.include_memory
        {
            return Err(MemoryStoreError::InvalidInput("memory retrieval plane"));
        }
        Self::retrieve_with_connection(&self.connection, query, Some(plane))
    }

    fn retrieve_with_connection(
        connection: &Connection,
        query: &RetrievalQuery,
        plane: Option<MemoryPlane>,
    ) -> Result<Vec<RetrievalHit>, MemoryStoreError> {
        validate_query(query)?;
        let fts_query = scoped_fts_query(query)?;
        let candidate_limit = i64::from(query.limit).saturating_mul(8).min(800);
        let mut hits = Vec::new();
        if query.include_memory
            && memory_recall_enabled(connection, query.scope.owner_id, query.scope.profile_id)?
        {
            hits.extend(Self::retrieve_memory_candidates(
                connection,
                query,
                &fts_query,
                candidate_limit,
                plane,
            )?);
        }
        if query.include_new_knowledge
            && plane.is_none_or(|value| value == MemoryPlane::NewKnowledge)
        {
            hits.extend(Self::retrieve_knowledge_candidates(
                connection,
                query,
                &fts_query,
                candidate_limit,
            )?);
        }
        sort_and_truncate_hits(&mut hits, query.limit);
        Ok(hits)
    }

    /// Retrieve several independent query angles, fuse them deterministically,
    /// and atomically retain a non-content selection/exclusion audit.
    ///
    /// Query text and recalled content are not persisted. The audit retains
    /// exact query hashes, record revisions, source handles, bounds, and every
    /// bounded fusion exclusion.
    ///
    /// # Errors
    ///
    /// Rejects mismatched scopes/times/options, malformed bounds or identities,
    /// duplicate query angles, invalid candidates, and any failed atomic audit
    /// insertion.
    pub fn retrieve_fused_audited(
        &mut self,
        request: &RetrievalAuditRequest,
    ) -> Result<AuditedRetrieval, MemoryStoreError> {
        validate_retrieval_audit_request(request)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut query_hits = Vec::with_capacity(request.queries.len());
        for query in &request.queries {
            query_hits.push(Self::retrieve_with_connection(&transaction, query, None)?);
        }
        let fused = fuse_retrieval_queries(&query_hits, request.fusion_policy)
            .map_err(|_| MemoryStoreError::InvalidInput("retrieval fusion"))?;
        let mut angles = Vec::with_capacity(request.queries.len());
        for (query_ordinal, (query, hits)) in request.queries.iter().zip(&query_hits).enumerate() {
            let query_ordinal = u32::try_from(query_ordinal)
                .map_err(|_| MemoryStoreError::InvalidInput("retrieval audit angles"))?;
            let candidate_count = u32::try_from(hits.len())
                .map_err(|_| MemoryStoreError::InvalidInput("retrieval audit candidates"))?;
            angles.push(RetrievalAngleAudit {
                query_ordinal,
                query_sha256: Sha256Digest::hash(query.text.as_bytes()),
                requested_limit: query.limit,
                candidate_count,
            });
        }
        let candidate_set_sha256 =
            digest_retrieval_candidate_set(&angles, &fused.selections, &fused.exclusions)?;
        let first = request
            .queries
            .first()
            .ok_or(MemoryStoreError::InvalidInput("retrieval audit angles"))?;
        let mut audit = RetrievalAudit {
            audit_id: request.audit_id,
            scope: first.scope.clone(),
            applicability: first.applicability.clone(),
            applicable_at_ms: first.applicable_at_ms,
            include_memory: first.include_memory,
            include_new_knowledge: first.include_new_knowledge,
            angles,
            fusion_policy: request.fusion_policy,
            selections: fused.selections,
            exclusions: fused.exclusions,
            candidate_set_sha256,
            occurred_at_ms: request.occurred_at_ms,
            integrity_sha256: Sha256Digest::hash(&[]),
        };
        audit.integrity_sha256 = digest_retrieval_audit(&audit)?;
        insert_retrieval_audit(&transaction, &audit)?;
        transaction.commit()?;
        Ok(AuditedRetrieval {
            hits: fused.hits,
            audit,
        })
    }

    /// Load and independently verify one immutable retrieval audit.
    ///
    /// # Errors
    ///
    /// Fails when the audit does not exist or any stored projection, identity,
    /// count, or integrity digest is inconsistent.
    pub fn retrieval_audit(&self, audit_id: EventId) -> Result<RetrievalAudit, MemoryStoreError> {
        load_retrieval_audit(&self.connection, audit_id)
    }

    /// Rebuild both derived FTS5 projections from immutable versions and
    /// current lifecycle heads inside one immediate transaction.
    ///
    /// The before and after digests exclude `SQLite` row IDs, so an equivalent
    /// rebuild has the same canonical projection identity even when FTS5
    /// allocates different internal rows. This operation can repair a missing
    /// or stray projection but cannot alter canonical memory or knowledge.
    ///
    /// # Errors
    ///
    /// Rejects a malformed operation/time and fails closed when canonical
    /// versions, heads, or the rebuilt projection are inconsistent.
    pub fn rebuild_search_projections(
        &mut self,
        operation_id: EventId,
        occurred_at_ms: i64,
    ) -> Result<SearchProjectionRebuildReceipt, MemoryStoreError> {
        if !operation_id.is_v7() || occurred_at_ms < 0 {
            return Err(MemoryStoreError::InvalidInput("search projection rebuild"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (_, memory_before_sha256) = search_projection_digest(&transaction, "memory")?;
        let (_, knowledge_before_sha256) = search_projection_digest(&transaction, "knowledge")?;
        rebuild_search_projection_rows(&transaction)?;
        verify_fts_projection(&transaction, "memory")?;
        verify_fts_projection(&transaction, "knowledge")?;
        let (memory_rows, memory_after_sha256) = search_projection_digest(&transaction, "memory")?;
        let (knowledge_rows, knowledge_after_sha256) =
            search_projection_digest(&transaction, "knowledge")?;
        let mut receipt = SearchProjectionRebuildReceipt {
            operation_id,
            occurred_at_ms,
            memory_rows,
            knowledge_rows,
            memory_before_sha256,
            knowledge_before_sha256,
            memory_after_sha256,
            knowledge_after_sha256,
            integrity_sha256: Sha256Digest::hash(&[]),
        };
        receipt.integrity_sha256 = digest_search_projection_rebuild(&receipt)?;
        transaction.commit()?;
        Ok(receipt)
    }

    fn retrieve_memory_candidates(
        connection: &Connection,
        query: &RetrievalQuery,
        fts_query: &str,
        candidate_limit: i64,
        plane: Option<MemoryPlane>,
    ) -> Result<Vec<RetrievalHit>, MemoryStoreError> {
        let mut statement = connection.prepare(
            "SELECT f.stable_id, f.version,
                    CAST(bm25(memory_fts, 0.0, 0.0, 0.0, 1.0) * 1000000 AS INTEGER)
                        AS rank_micros,
                    f.content
             FROM memory_fts f
             JOIN memory_fts_rows r
               ON r.fts_rowid = f.rowid AND r.stable_id = f.stable_id
             JOIN memory_heads h ON h.memory_id = f.stable_id
             JOIN memory_versions v
               ON v.memory_id = h.memory_id AND v.version = h.current_version
             WHERE memory_fts MATCH ?1 AND h.admission = 'recallable'
               AND h.lifecycle = 'current' AND h.verification <> 'disputed'
               AND f.version = CAST(h.current_version AS TEXT)
               AND v.owner_id = ?2
               AND (v.profile_id IS NULL OR v.profile_id = ?3)
               AND (v.project_id IS NULL OR v.project_id = ?4)
               AND (v.conversation_id IS NULL OR v.project_id IS ?4)
               AND (v.conversation_id IS NULL OR v.conversation_id = ?5)
               AND (v.valid_from_ms IS NULL OR v.valid_from_ms <= ?6)
               AND (v.valid_until_ms IS NULL OR v.valid_until_ms > ?6)
               AND (v.expires_at_ms IS NULL OR v.expires_at_ms > ?6)
               AND (v.task_id IS NULL OR v.task_id = ?7)
               AND (v.branch_id IS NULL OR v.branch_id = ?8)
               AND (v.workspace_revision IS NULL OR v.workspace_revision = ?9)
               AND (?10 IS NULL
                    OR (?10 = 'conversation' AND v.scope_kind IN ('conversation', 'task'))
                    OR (?10 = 'owner_profile' AND v.scope_kind IN ('profile', 'owner_global'))
                    OR (?10 = 'project' AND v.scope_kind = 'project')
                    OR (?10 = 'experience' AND v.kind = 'procedure'
                        AND COALESCE(CASE WHEN json_valid(v.content)
                            THEN json_extract(v.content, '$.schema') END, '')
                            = 'local-ai-experience-v1')
                    OR (?10 = 'procedure' AND v.kind = 'procedure'
                        AND COALESCE(CASE WHEN json_valid(v.content)
                            THEN json_extract(v.content, '$.schema') END, '')
                            <> 'local-ai-experience-v1'))
             ORDER BY rank_micros, v.observed_at_ms DESC, f.stable_id LIMIT ?11",
        )?;
        let rows = statement.query_map(
            params![
                fts_query,
                query.scope.owner_id.to_string(),
                query.scope.profile_id.map(|value| value.to_string()),
                query.scope.project_id.map(|value| value.to_string()),
                query.scope.conversation_id.map(|value| value.to_string()),
                query.applicable_at_ms,
                query.applicability.task_id.map(|value| value.to_string()),
                query.applicability.branch_id.map(|value| value.to_string()),
                query.applicability.workspace_revision,
                plane.map(encode_retrieval_memory_plane),
                candidate_limit,
            ],
            indexed_candidate_from_row,
        )?;
        let mut hits = Vec::new();
        for row in rows {
            let (stable_id, version, rank_micros, indexed_content) = row?;
            let memory_id = parse_memory_id(&stable_id)?;
            let version = parse_fts_version(&version, "FTS memory version")?;
            let mut record = load_memory_version(connection, memory_id, version)?;
            if record.content != indexed_content {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let (head_version, state) =
                memory_head(connection, memory_id)?.ok_or(MemoryStoreError::IntegrityMismatch)?;
            if head_version != version || !state.is_recallable() {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            record.state = state;
            if scope_allows_memory(&query.scope, &query.applicability, &record)
                && memory_derivation_is_current(connection, &record, 0)?
            {
                hits.push(memory_hit(
                    record,
                    rank_micros,
                    &query.scope,
                    &query.applicability,
                ));
            }
        }
        Ok(hits)
    }

    fn retrieve_knowledge_candidates(
        connection: &Connection,
        query: &RetrievalQuery,
        fts_query: &str,
        candidate_limit: i64,
    ) -> Result<Vec<RetrievalHit>, MemoryStoreError> {
        let mut statement = connection.prepare(
            "SELECT f.stable_id, f.version,
                    CAST(bm25(knowledge_fts, 0.0, 0.0, 0.0, 1.0) * 1000000 AS INTEGER)
                        AS rank_micros,
                    f.content
             FROM knowledge_fts f
             JOIN knowledge_fts_rows r
               ON r.fts_rowid = f.rowid AND r.stable_id = f.stable_id
             JOIN knowledge_heads h ON h.knowledge_id = f.stable_id
             JOIN knowledge_versions v
               ON v.knowledge_id = h.knowledge_id AND v.version = h.current_version
             WHERE knowledge_fts MATCH ?1 AND h.admission = 'recallable'
               AND h.lifecycle = 'current' AND h.verification <> 'disputed'
               AND f.version = CAST(h.current_version AS TEXT)
               AND v.owner_id = ?2
               AND (v.profile_id IS NULL OR v.profile_id = ?3)
               AND (v.project_id IS NULL OR v.project_id = ?4)
               AND (v.conversation_id IS NULL OR v.project_id IS ?4)
               AND (v.conversation_id IS NULL OR v.conversation_id = ?5)
               AND (v.valid_from_ms IS NULL OR v.valid_from_ms <= ?6)
               AND (v.valid_until_ms IS NULL OR v.valid_until_ms > ?6)
               AND (v.expires_at_ms IS NULL OR v.expires_at_ms > ?6)
               AND (v.task_id IS NULL OR v.task_id = ?7)
               AND (v.branch_id IS NULL OR v.branch_id = ?8)
               AND (v.workspace_revision IS NULL OR v.workspace_revision = ?9)
             ORDER BY rank_micros, v.observed_at_ms DESC, f.stable_id LIMIT ?10",
        )?;
        let rows = statement.query_map(
            params![
                fts_query,
                query.scope.owner_id.to_string(),
                query.scope.profile_id.map(|value| value.to_string()),
                query.scope.project_id.map(|value| value.to_string()),
                query.scope.conversation_id.map(|value| value.to_string()),
                query.applicable_at_ms,
                query.applicability.task_id.map(|value| value.to_string()),
                query.applicability.branch_id.map(|value| value.to_string()),
                query.applicability.workspace_revision,
                candidate_limit
            ],
            indexed_candidate_from_row,
        )?;
        let mut hits = Vec::new();
        for row in rows {
            let (stable_id, version, rank_micros, indexed_content) = row?;
            let knowledge_id = parse_knowledge_id(&stable_id)?;
            let version = parse_fts_version(&version, "FTS knowledge version")?;
            let mut record = load_knowledge_version(connection, knowledge_id, version)?;
            if record.content != indexed_content {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let (head_version, state) = knowledge_head(connection, knowledge_id)?
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            if head_version != version || !state.is_recallable() {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            record.state = state;
            if scope_allows(&query.scope, &record.scope)
                && applicability_allows(&query.applicability, &record.applicability)
                && knowledge_derivation_is_current(connection, &record, 0)?
            {
                hits.push(knowledge_hit(
                    record,
                    rank_micros,
                    &query.scope,
                    &query.applicability,
                ));
            }
        }
        Ok(hits)
    }

    /// Publish one immutable, typed compaction over the complete visible branch
    /// history through an exact message sequence.
    ///
    /// Raw messages remain authoritative. The controller resolves every source
    /// handle, requires complete coverage, verifies exact blocks byte-for-byte,
    /// and advances the branch head only through an exact compare-and-swap.
    /// An exact publication replay returns the retained revision after restart,
    /// including after a newer revision, without rewinding the branch head.
    ///
    /// # Errors
    ///
    /// Rejects incomplete or foreign source coverage, stale heads, malformed
    /// blocks, invalid branch lineage, or database errors. Compaction preserves
    /// already-retained conversation content; heuristic secret detection must
    /// not veto that history or its summaries.
    #[allow(clippy::too_many_lines)] // Keep the publication transaction auditable and linear.
    pub fn publish_compaction(
        &mut self,
        draft: &CompactionDraft,
        event_id: EventId,
    ) -> Result<CompactionRevision, MemoryStoreError> {
        validate_compaction_draft(draft, event_id)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_conversation_scope(&transaction, draft.conversation_id, &draft.scope)?;
        let branch = load_branch_record(&transaction, draft.branch_id)?;
        if branch.conversation_id != draft.conversation_id {
            return Err(MemoryStoreError::NotFound);
        }

        let visible = collect_visible_branch_messages(
            &transaction,
            draft.conversation_id,
            draft.branch_id,
            draft.through_seq,
        )?;
        let Some(last_visible) = visible.last() else {
            return Err(MemoryStoreError::InvalidInput("empty compaction history"));
        };
        let latest_source_time = visible
            .iter()
            .map(|message| message.occurred_at_ms)
            .max()
            .ok_or(MemoryStoreError::InvalidInput("empty compaction history"))?;
        if last_visible.seq != draft.through_seq || draft.created_at_ms < latest_source_time {
            return Err(MemoryStoreError::InvalidInput("compaction boundary"));
        }
        let visible_by_id = visible
            .iter()
            .map(|message| (message.message_id, message))
            .collect::<BTreeMap<_, _>>();
        let visible_ids = visible_by_id.keys().copied().collect::<BTreeSet<_>>();
        let mut covered_ids = BTreeSet::new();
        let mut block_ids = BTreeSet::new();
        let mut blocks = Vec::with_capacity(draft.blocks.len());
        let mut total_content_bytes = 0_usize;
        for block_draft in &draft.blocks {
            if !block_ids.insert(block_draft.block_id) {
                return Err(MemoryStoreError::InvalidInput(
                    "duplicate compaction block identity",
                ));
            }
            total_content_bytes = total_content_bytes
                .checked_add(block_draft.content.len())
                .ok_or(MemoryStoreError::InvalidInput("compaction content size"))?;
            if total_content_bytes > MAX_COMPACTION_CONTENT_BYTES {
                return Err(MemoryStoreError::InvalidInput("compaction content size"));
            }
            let mut source_ids = BTreeSet::new();
            let mut sources = Vec::with_capacity(block_draft.source_message_ids.len());
            for source_id in &block_draft.source_message_ids {
                if !source_ids.insert(*source_id) {
                    return Err(MemoryStoreError::InvalidInput(
                        "duplicate compaction block source",
                    ));
                }
                let source = visible_by_id
                    .get(source_id)
                    .ok_or(MemoryStoreError::NotFound)?;
                covered_ids.insert(*source_id);
                sources.push(compaction_message_ref(source));
            }
            sources.sort_by_key(|source| (source.seq, source.message_id));
            if block_draft.fidelity == CompactionFidelity::Exact
                && (sources.len() != 1
                    || block_draft.content != visible_by_id[&sources[0].message_id].content)
            {
                return Err(MemoryStoreError::InvalidInput(
                    "exact compaction block fidelity",
                ));
            }
            let source_started_at_ms = sources
                .iter()
                .map(|source| source.occurred_at_ms)
                .min()
                .ok_or(MemoryStoreError::InvalidInput("compaction block sources"))?;
            let source_ended_at_ms = sources
                .iter()
                .map(|source| source.occurred_at_ms)
                .max()
                .ok_or(MemoryStoreError::InvalidInput("compaction block sources"))?;
            let source_set_sha256 = digest_compaction_message_refs(&sources)?;
            let mut block = CompactionBlock {
                block_id: block_draft.block_id,
                kind: block_draft.kind,
                fidelity: block_draft.fidelity,
                content: block_draft.content.clone(),
                sources,
                source_started_at_ms,
                source_ended_at_ms,
                source_set_sha256,
                integrity_sha256: Sha256Digest::from_bytes([0; 32]),
            };
            block.integrity_sha256 = digest_compaction_block(&block)?;
            blocks.push(block);
        }
        if covered_ids != visible_ids {
            return Err(MemoryStoreError::InvalidInput(
                "incomplete compaction source coverage",
            ));
        }
        let visible_refs = visible
            .iter()
            .map(compaction_message_ref)
            .collect::<Vec<_>>();
        let source_set_sha256 = digest_compaction_message_refs(&visible_refs)?;
        if let Some(replay) = replay_compaction_publication(
            &transaction,
            draft,
            event_id,
            &blocks,
            source_set_sha256,
        )? {
            transaction.commit()?;
            return Ok(replay);
        }

        // Prepare against the exact historical predecessor first. A candidate
        // that exceeded serialization capacity keeps that result after a later
        // publication changes the mutable head; nothing has been written yet.
        let (version, previous) = match draft.expected_previous {
            None => (1, None),
            Some(expected) => {
                let prior = load_compaction_revision(&transaction, expected.compaction_id)
                    .map_err(|error| match error {
                        MemoryStoreError::NotFound => MemoryStoreError::StaleRevision,
                        other => other,
                    })?;
                if compaction_revision_ref(&prior) != expected
                    || prior.scope != draft.scope
                    || prior.conversation_id != draft.conversation_id
                    || prior.branch_id != draft.branch_id
                    || prior.through_seq > draft.through_seq
                {
                    return Err(MemoryStoreError::StaleRevision);
                }
                (
                    prior
                        .version
                        .checked_add(1)
                        .ok_or(MemoryStoreError::InvalidInput("compaction version"))?,
                    Some(expected),
                )
            }
        };
        if previous.is_some_and(|prior| prior.compaction_id == draft.compaction_id) {
            return Err(MemoryStoreError::InvalidInput("compaction identity reuse"));
        }
        let mut record = CompactionRevision {
            compaction_id: draft.compaction_id,
            version,
            previous,
            scope: draft.scope.clone(),
            conversation_id: draft.conversation_id,
            branch_id: draft.branch_id,
            through_seq: draft.through_seq,
            blocks,
            source_message_count: u64::try_from(visible.len())
                .map_err(|_| MemoryStoreError::InvalidInput("compaction source count"))?,
            source_set_sha256,
            created_at_ms: draft.created_at_ms,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
            advisory_only: true,
        };
        record.integrity_sha256 = digest_compaction_revision(&record)?;
        let record_json = checked_compaction_json(&record)?;
        let prior_head = transaction
            .query_row(
                "SELECT compaction_id, version FROM compaction_heads WHERE branch_id = ?1",
                [draft.branch_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        i64_to_u64(row.get(1)?, "compaction version")?,
                    ))
                },
            )
            .optional()?;
        if prior_head
            != previous.map(|expected| (expected.compaction_id.to_string(), expected.version))
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        insert_compaction_revision(&transaction, &record, &record_json, event_id)?;
        match previous {
            None => {
                transaction.execute(
                    "INSERT INTO compaction_heads(
                        branch_id, compaction_id, version, through_seq, updated_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        record.branch_id.to_string(),
                        record.compaction_id.to_string(),
                        u64_to_i64(record.version)?,
                        u64_to_i64(record.through_seq)?,
                        record.created_at_ms,
                    ],
                )?;
            }
            Some(prior) => {
                let changed = transaction.execute(
                    "UPDATE compaction_heads
                     SET compaction_id = ?2, version = ?3,
                         through_seq = ?4, updated_at_ms = ?5
                     WHERE branch_id = ?1 AND compaction_id = ?6 AND version = ?7",
                    params![
                        record.branch_id.to_string(),
                        record.compaction_id.to_string(),
                        u64_to_i64(record.version)?,
                        u64_to_i64(record.through_seq)?,
                        record.created_at_ms,
                        prior.compaction_id.to_string(),
                        u64_to_i64(prior.version)?,
                    ],
                )?;
                if changed != 1 {
                    return Err(MemoryStoreError::StaleRevision);
                }
            }
        }
        enforce_owner_storage_quota(&transaction, draft.scope.owner_id, draft.created_at_ms)?;
        transaction.commit()?;
        Ok(record)
    }

    /// Load an exact retained compaction independently of the current head.
    ///
    /// # Errors
    ///
    /// Rejects a changed identity, scope or digest, and invalidated raw sources.
    pub fn compaction_revision(
        &self,
        scope: &ContextScope,
        expected: CompactionRevisionRef,
    ) -> Result<CompactionRevision, MemoryStoreError> {
        validate_query_scope(scope)?;
        if !expected.compaction_id.is_v7() || expected.version == 0 {
            return Err(MemoryStoreError::InvalidInput("compaction revision lookup"));
        }
        let record = load_compaction_revision(&self.connection, expected.compaction_id)?;
        if record.scope != *scope || compaction_revision_ref(&record) != expected {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        ensure_conversation_scope(&self.connection, record.conversation_id, scope)?;
        Ok(record)
    }

    /// Load the current compaction for an exact authorized conversation branch.
    ///
    /// # Errors
    ///
    /// Returns not-found, scope, stale projection, malformed record, or digest
    /// errors. Derived content is always returned as advisory data.
    pub fn current_compaction(
        &self,
        scope: &ContextScope,
        conversation_id: ConversationId,
        branch_id: BranchId,
    ) -> Result<CompactionRevision, MemoryStoreError> {
        validate_query_scope(scope)?;
        if !conversation_id.is_v7()
            || !branch_id.is_v7()
            || scope.conversation_id != Some(conversation_id)
        {
            return Err(MemoryStoreError::InvalidInput("compaction lookup"));
        }
        ensure_conversation_scope(&self.connection, conversation_id, scope)?;
        let (compaction_id, head_version, head_through_seq, head_updated_at_ms) = self
            .connection
            .query_row(
                "SELECT compaction_id, version, through_seq, updated_at_ms
                 FROM compaction_heads WHERE branch_id = ?1",
                [branch_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        i64_to_u64(row.get(1)?, "compaction version")?,
                        i64_to_u64(row.get(2)?, "compaction through sequence")?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        let record =
            load_compaction_revision(&self.connection, parse_compaction_id(&compaction_id)?)?;
        if record.scope != *scope
            || record.conversation_id != conversation_id
            || record.branch_id != branch_id
            || record.version != head_version
            || record.through_seq != head_through_seq
            || record.created_at_ms != head_updated_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        Ok(record)
    }

    /// Publish a deterministic gzip working-context artifact and its immutable
    /// source manifest. The compressed object is stored before the `SQLite`
    /// publication transaction, so an interruption can leave only a harmless
    /// unreferenced content-addressed object.
    ///
    /// # Errors
    ///
    /// Rejects invalid scope/source identities, suspected secrets, duplicate
    /// artifacts, unavailable evidence, or storage/database failures.
    #[allow(clippy::too_many_lines)] // Keep object publication and DB commit visibly separated.
    pub fn publish_working_context_artifact(
        &mut self,
        draft: &WorkingContextArtifactDraft,
        event_id: EventId,
        evidence: &EvidenceStore,
    ) -> Result<WorkingContextArtifact, MemoryStoreError> {
        validate_working_context_artifact_draft(draft, event_id)?;
        let mut sources = draft.sources.clone();
        canonicalize_working_context_sources(&mut sources);
        let source_set_sha256 = digest_working_context_sources(&sources)?;
        let compressed = deterministic_gzip(draft.content.as_bytes())?;
        let compressed_receipt = evidence.put_bytes(&compressed)?;
        let original_utf8_bytes = u64::try_from(draft.content.len())
            .map_err(|_| MemoryStoreError::InvalidInput("working-context size"))?;
        let compressed_bytes = u64::try_from(compressed.len())
            .map_err(|_| MemoryStoreError::InvalidInput("working-context size"))?;

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_storage_quota(&transaction, draft.scope.owner_id, draft.created_at_ms)?;
        if let Some(conversation_id) = draft.scope.conversation_id {
            ensure_conversation_scope(&transaction, conversation_id, &draft.scope)?;
        }
        ensure_applicability_scope(&transaction, &draft.scope, &draft.applicability)?;
        verify_working_context_sources(
            &transaction,
            &draft.scope,
            &draft.applicability,
            &sources,
            evidence,
        )?;
        let mut record = WorkingContextArtifact {
            artifact_id: draft.artifact_id,
            scope: draft.scope.clone(),
            applicability: draft.applicability.clone(),
            kind: draft.kind,
            status: WorkingContextArtifactStatus::Active,
            sources,
            source_set_sha256,
            content_sha256: Sha256Digest::hash(draft.content.as_bytes()),
            compressed_sha256: compressed_receipt.sha256,
            original_utf8_bytes,
            compressed_bytes,
            created_at_ms: draft.created_at_ms,
            expires_at_ms: draft.expires_at_ms,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        record.integrity_sha256 = digest_working_context_artifact(&record)?;
        insert_working_context_artifact(&transaction, &record, event_id)?;
        enforce_owner_storage_quota(&transaction, draft.scope.owner_id, draft.created_at_ms)?;
        transaction.commit()?;
        Ok(record)
    }

    /// Load, revalidate, and decompress one active artifact under an exact
    /// authorized scope and applicability tuple.
    ///
    /// # Errors
    ///
    /// Fails closed for stale scope, inactive/expired state, source changes,
    /// object corruption, non-canonical gzip, size overflow, or invalid UTF-8.
    pub fn read_working_context_artifact(
        &self,
        artifact_id: WorkingContextArtifactId,
        scope: &ContextScope,
        applicability: &ClaimApplicability,
        applicable_at_ms: i64,
        evidence: &EvidenceStore,
    ) -> Result<(WorkingContextArtifact, String), MemoryStoreError> {
        validate_working_context_lookup(artifact_id, scope, applicability, applicable_at_ms)?;
        let record = load_working_context_artifact(&self.connection, artifact_id)?;
        if record.scope != *scope || record.applicability != *applicability {
            return Err(MemoryStoreError::NotFound);
        }
        if record.status != WorkingContextArtifactStatus::Active {
            return Err(MemoryStoreError::WorkingContextUnavailable {
                status: record.status,
            });
        }
        if record
            .expires_at_ms
            .is_some_and(|expires_at_ms| expires_at_ms <= applicable_at_ms)
        {
            return Err(MemoryStoreError::WorkingContextUnavailable {
                status: WorkingContextArtifactStatus::Expired,
            });
        }
        verify_working_context_sources(
            &self.connection,
            &record.scope,
            &record.applicability,
            &record.sources,
            evidence,
        )?;
        let content = read_working_context_content(&record, evidence)?;
        Ok((record, content))
    }

    /// Compare-and-swap one artifact lifecycle projection. Immutable metadata
    /// and bytes are never rewritten by a lifecycle transition.
    ///
    /// # Errors
    ///
    /// Rejects unauthorized owners, illegal or stale transitions, invalid
    /// event identities/times, malformed records, or database errors.
    pub fn transition_working_context_artifact(
        &mut self,
        authorizing_owner_id: OwnerId,
        transition: &WorkingContextArtifactTransition,
    ) -> Result<WorkingContextArtifact, MemoryStoreError> {
        validate_working_context_transition(authorizing_owner_id, transition)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = load_working_context_artifact(&transaction, transition.artifact_id)?;
        if record.scope.owner_id != authorizing_owner_id {
            return Err(MemoryStoreError::NotFound);
        }
        if record.integrity_sha256 != transition.expected_integrity_sha256
            || record.status != transition.expected_status
            || transition.occurred_at_ms < record.created_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let changed = transaction.execute(
            "UPDATE working_context_artifact_heads
             SET status = ?2, updated_at_ms = ?3
             WHERE artifact_id = ?1 AND status = ?4 AND updated_at_ms <= ?3",
            params![
                transition.artifact_id.to_string(),
                encode_working_context_status(transition.new_status),
                transition.occurred_at_ms,
                encode_working_context_status(transition.expected_status),
            ],
        )?;
        if changed != 1 {
            return Err(MemoryStoreError::StaleRevision);
        }
        let payload = WorkingContextArtifactEventPayload {
            artifact_id: transition.artifact_id,
            integrity_sha256: record.integrity_sha256,
            prior_status: Some(transition.expected_status),
            status: transition.new_status,
        };
        transaction.execute(
            "INSERT INTO working_context_artifact_events(
                event_id, artifact_id, event_kind, occurred_at_ms, payload_json
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                transition.event_id.to_string(),
                transition.artifact_id.to_string(),
                encode_working_context_status(transition.new_status),
                transition.occurred_at_ms,
                checked_json(&payload)?,
            ],
        )?;
        transaction.commit()?;
        load_working_context_artifact(&self.connection, transition.artifact_id)
    }

    /// Atomically append and publish a hash-bound continuation capsule.
    ///
    /// The expected prior capsule and workspace revision form a compare-and-swap
    /// boundary. Source files or task state are not changed by this operation.
    ///
    /// # Errors
    ///
    /// Fails for invalid state, stale prior identity/revision, or database error.
    #[allow(clippy::too_many_lines)] // Keep the capsule compare-and-swap transaction linear.
    pub fn save_capsule(
        &mut self,
        draft: &CapsuleDraft,
        evidence: &EvidenceStore,
    ) -> Result<CapsuleHead, MemoryStoreError> {
        validate_capsule(draft)?;
        verify_capsule_evidence(&draft.task_state, evidence)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_conversation_scope(&transaction, draft.conversation_id, &draft.scope)?;
        let prior: Option<(String, u64, String, String, Vec<u8>)> = transaction
            .query_row(
                "SELECT h.capsule_id, h.version, h.workspace_revision,
                        c.record_json, c.integrity_sha256
                 FROM capsule_heads h
                 JOIN capsules c ON c.capsule_id = h.capsule_id
                 WHERE h.task_id = ?1",
                [draft.task_state.task_id.to_string()],
                |row| {
                    Ok((
                        row.get(0)?,
                        i64_to_u64(row.get(1)?, "capsule version")?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let version = match &prior {
            None => {
                if draft.expected_previous_capsule.is_some()
                    || draft.expected_previous_workspace_revision.is_some()
                {
                    return Err(MemoryStoreError::StaleRevision);
                }
                1
            }
            Some((capsule_id, version, workspace_revision, record_json, stored_digest)) => {
                if draft
                    .expected_previous_capsule
                    .map(|value| value.to_string())
                    .as_ref()
                    != Some(capsule_id)
                    || draft.expected_previous_workspace_revision.as_ref()
                        != Some(workspace_revision)
                {
                    return Err(MemoryStoreError::StaleRevision);
                }
                let prior_record: CapsuleHead = serde_json::from_str(record_json)?;
                let stored_digest = decode_digest(stored_digest)?;
                if prior_record.capsule_id.to_string() != *capsule_id
                    || prior_record.version != *version
                    || prior_record.task_state.task_id != draft.task_state.task_id
                    || prior_record.scope != draft.scope
                    || prior_record.conversation_id != draft.conversation_id
                    || prior_record.task_state.goal_id != draft.task_state.goal_id
                    || prior_record.task_state.immutable_goal != draft.task_state.immutable_goal
                    || prior_record.task_state.workspace_revision != *workspace_revision
                    || prior_record.integrity_sha256 != stored_digest
                    || digest_capsule_record(&prior_record)? != stored_digest
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                verify_capsule_projection(&transaction, &prior_record)?;
                version
                    .checked_add(1)
                    .ok_or(MemoryStoreError::InvalidInput("capsule version"))?
            }
        };
        let previous_capsule = draft.expected_previous_capsule;
        let mut record = CapsuleHead {
            capsule_id: draft.capsule_id,
            version,
            scope: draft.scope.clone(),
            conversation_id: draft.conversation_id,
            task_state: draft.task_state.clone(),
            previous_capsule,
            created_at_ms: draft.created_at_ms,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        let digest = digest_capsule_record(&record)?;
        record.integrity_sha256 = digest;
        let record_json = checked_json(&record)?;
        transaction.execute(
            "INSERT INTO capsules(
                capsule_id, task_id, version, owner_id, profile_id, project_id,
                conversation_id, previous_capsule_id, workspace_revision,
                created_at_ms, record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                draft.capsule_id.to_string(),
                draft.task_state.task_id.to_string(),
                u64_to_i64(version)?,
                draft.scope.owner_id.to_string(),
                draft.scope.profile_id.map(|value| value.to_string()),
                draft.scope.project_id.map(|value| value.to_string()),
                draft.conversation_id.to_string(),
                previous_capsule.map(|value| value.to_string()),
                draft.task_state.workspace_revision,
                draft.created_at_ms,
                record_json,
                digest.as_bytes().as_slice()
            ],
        )?;
        match prior {
            None => {
                transaction.execute(
                    "INSERT INTO capsule_heads(
                        task_id, capsule_id, version, workspace_revision, updated_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        draft.task_state.task_id.to_string(),
                        draft.capsule_id.to_string(),
                        u64_to_i64(version)?,
                        draft.task_state.workspace_revision,
                        draft.created_at_ms
                    ],
                )?;
            }
            Some((prior_id, prior_version, prior_workspace, _, _)) => {
                let changed = transaction.execute(
                    "UPDATE capsule_heads
                     SET capsule_id = ?2, version = ?3,
                         workspace_revision = ?4, updated_at_ms = ?5
                     WHERE task_id = ?1 AND capsule_id = ?6
                       AND version = ?7 AND workspace_revision = ?8",
                    params![
                        draft.task_state.task_id.to_string(),
                        draft.capsule_id.to_string(),
                        u64_to_i64(version)?,
                        draft.task_state.workspace_revision,
                        draft.created_at_ms,
                        prior_id,
                        u64_to_i64(prior_version)?,
                        prior_workspace
                    ],
                )?;
                if changed != 1 {
                    return Err(MemoryStoreError::StaleRevision);
                }
            }
        }
        enforce_owner_storage_quota(&transaction, draft.scope.owner_id, draft.created_at_ms)?;
        transaction.commit()?;
        Ok(record)
    }

    /// Load the current capsule only if it matches the authorized scope and
    /// exact workspace revision, then verify its stored digest.
    ///
    /// # Errors
    ///
    /// Returns stale, not-found, malformed, or integrity errors.
    pub fn load_capsule(
        &self,
        task_id: TaskId,
        scope: &ContextScope,
        expected_workspace_revision: &str,
        evidence: &EvidenceStore,
    ) -> Result<CapsuleHead, MemoryStoreError> {
        validate_query_scope(scope)?;
        if !task_id.is_v7() || !valid_text(expected_workspace_revision, 1024) {
            return Err(MemoryStoreError::InvalidInput("capsule lookup"));
        }
        let (head_capsule_id, head_version, record_json, stored_digest, head_workspace): (
            String,
            u64,
            String,
            Vec<u8>,
            String,
        ) = self
            .connection
            .query_row(
                "SELECT h.capsule_id, h.version, c.record_json,
                        c.integrity_sha256, h.workspace_revision
                 FROM capsule_heads h
                 JOIN capsules c ON c.capsule_id = h.capsule_id
                 WHERE h.task_id = ?1",
                [task_id.to_string()],
                |row| {
                    Ok((
                        row.get(0)?,
                        i64_to_u64(row.get(1)?, "capsule version")?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        if head_workspace != expected_workspace_revision {
            return Err(MemoryStoreError::StaleRevision);
        }
        let record: CapsuleHead = serde_json::from_str(&record_json)?;
        let stored_digest = decode_digest(&stored_digest)?;
        if record.capsule_id.to_string() != head_capsule_id
            || record.version != head_version
            || record.task_state.task_id != task_id
            || &record.scope != scope
            || record.task_state.workspace_revision != expected_workspace_revision
            || record.integrity_sha256 != stored_digest
            || digest_capsule_record(&record)? != stored_digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        verify_capsule_projection(&self.connection, &record)?;
        verify_capsule_evidence(&record.task_state, evidence)?;
        Ok(record)
    }

    /// Load one immutable historical capsule by its exact identity for audits
    /// of records that legitimately precede the current capsule head.
    pub(crate) fn load_capsule_revision(
        &self,
        capsule_id: CapsuleId,
        evidence: &EvidenceStore,
    ) -> Result<CapsuleHead, MemoryStoreError> {
        if !capsule_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("capsule ID"));
        }
        let (record_json, stored_digest): (String, Vec<u8>) = self
            .connection
            .query_row(
                "SELECT record_json, integrity_sha256 FROM capsules WHERE capsule_id = ?1",
                [capsule_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        let record: CapsuleHead = serde_json::from_str(&record_json)?;
        let stored_digest = decode_digest(&stored_digest)?;
        if record.capsule_id != capsule_id
            || record.integrity_sha256 != stored_digest
            || digest_capsule_record(&record)? != stored_digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        verify_capsule_projection(&self.connection, &record)?;
        verify_capsule_evidence(&record.task_state, evidence)?;
        Ok(record)
    }
}

fn validate_compaction_draft(
    draft: &CompactionDraft,
    event_id: EventId,
) -> Result<(), MemoryStoreError> {
    validate_query_scope(&draft.scope)?;
    if !draft.compaction_id.is_v7()
        || !event_id.is_v7()
        || !draft.conversation_id.is_v7()
        || !draft.branch_id.is_v7()
        || draft.scope.conversation_id != Some(draft.conversation_id)
        || draft.through_seq == 0
        || draft.created_at_ms < 0
        || draft.blocks.is_empty()
        || draft.blocks.len() > MAX_COMPACTION_BLOCKS
        || draft
            .expected_previous
            .is_some_and(|reference| !reference.compaction_id.is_v7() || reference.version == 0)
    {
        return Err(MemoryStoreError::InvalidInput("compaction draft"));
    }
    for block in &draft.blocks {
        if !block.block_id.is_v7()
            || !valid_text(&block.content, MAX_RECORD_BYTES)
            || block.source_message_ids.is_empty()
            || block.source_message_ids.len() > MAX_COMPACTION_SOURCES_PER_BLOCK
            || block
                .source_message_ids
                .iter()
                .any(|source| !source.is_v7())
        {
            return Err(MemoryStoreError::InvalidInput("compaction block"));
        }
    }
    Ok(())
}

pub(crate) fn visible_branch_cutoffs(
    connection: &Connection,
    conversation_id: ConversationId,
    branch_id: BranchId,
    through_seq: u64,
) -> Result<Vec<(BranchId, u64)>, MemoryStoreError> {
    let mut branch_cutoffs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current_branch_id = branch_id;
    let mut cutoff = through_seq;
    let mut reached_root = false;
    for _ in 0..128 {
        if !seen.insert(current_branch_id) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let branch = load_branch_record(connection, current_branch_id)?;
        if branch.conversation_id != conversation_id {
            return Err(MemoryStoreError::NotFound);
        }
        branch_cutoffs.push((current_branch_id, cutoff));
        match (branch.parent_branch_id, branch.forked_from_message_id) {
            (None, None) => {
                reached_root = true;
                break;
            }
            (Some(parent_branch_id), Some(forked_from_message_id)) => {
                let fork = load_message(connection, forked_from_message_id)?;
                if fork.conversation_id != conversation_id || fork.branch_id != parent_branch_id {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                current_branch_id = parent_branch_id;
                cutoff = fork.seq;
            }
            _ => return Err(MemoryStoreError::IntegrityMismatch),
        }
    }
    if !reached_root {
        return Err(MemoryStoreError::InvalidStoredValue("branch depth"));
    }

    Ok(branch_cutoffs)
}

fn collect_visible_branch_messages(
    connection: &Connection,
    conversation_id: ConversationId,
    branch_id: BranchId,
    through_seq: u64,
) -> Result<Vec<MessageRecord>, MemoryStoreError> {
    let branch_cutoffs =
        visible_branch_cutoffs(connection, conversation_id, branch_id, through_seq)?;
    let mut messages = Vec::new();
    for (visible_branch_id, visible_through_seq) in branch_cutoffs {
        let mut statement = connection.prepare(
            "SELECT seq, message_id, conversation_id, branch_id, role, content,
                    occurred_at_ms, parent_message_id, retry_of_message_id,
                    edit_of_message_id, integrity_sha256
             FROM messages
             WHERE conversation_id = ?1 AND branch_id = ?2 AND seq <= ?3
             ORDER BY seq",
        )?;
        let rows = statement.query_map(
            params![
                conversation_id.to_string(),
                visible_branch_id.to_string(),
                u64_to_i64(visible_through_seq)?,
            ],
            message_from_row,
        )?;
        for message in rows {
            let message = message?;
            verify_message(&message)?;
            messages.push(message);
        }
    }
    messages.sort_by_key(|message| message.seq);
    let unique = messages
        .iter()
        .map(|message| message.message_id)
        .collect::<BTreeSet<_>>();
    if unique.len() != messages.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(messages)
}

fn compaction_message_ref(message: &MessageRecord) -> CompactionMessageRef {
    CompactionMessageRef {
        message_id: message.message_id,
        seq: message.seq,
        occurred_at_ms: message.occurred_at_ms,
        integrity_sha256: message.integrity_sha256,
    }
}

fn digest_compaction_message_refs(
    sources: &[CompactionMessageRef],
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_compaction_json(&("compaction-message-source-set-v1", sources))
}

fn digest_compaction_block(block: &CompactionBlock) -> Result<Sha256Digest, MemoryStoreError> {
    digest_compaction_json(&(
        "compaction-block-v1",
        block.block_id,
        block.kind,
        block.fidelity,
        &block.content,
        &block.sources,
        block.source_started_at_ms,
        block.source_ended_at_ms,
        block.source_set_sha256,
    ))
}

fn digest_compaction_revision(
    record: &CompactionRevision,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_compaction_json(&(
        "compaction-revision-v1",
        record.compaction_id,
        record.version,
        record.previous,
        &record.scope,
        record.conversation_id,
        record.branch_id,
        record.through_seq,
        &record.blocks,
        record.source_message_count,
        record.source_set_sha256,
        record.created_at_ms,
        record.advisory_only,
    ))
}

fn compaction_revision_ref(record: &CompactionRevision) -> CompactionRevisionRef {
    CompactionRevisionRef {
        compaction_id: record.compaction_id,
        version: record.version,
        integrity_sha256: record.integrity_sha256,
    }
}

fn replay_compaction_publication(
    connection: &Connection,
    draft: &CompactionDraft,
    event_id: EventId,
    blocks: &[CompactionBlock],
    source_set_sha256: Sha256Digest,
) -> Result<Option<CompactionRevision>, MemoryStoreError> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM compaction_revisions WHERE compaction_id = ?1)",
        [draft.compaction_id.to_string()],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    let retained = load_compaction_revision(connection, draft.compaction_id)?;
    if retained.previous != draft.expected_previous
        || retained.scope != draft.scope
        || retained.conversation_id != draft.conversation_id
        || retained.branch_id != draft.branch_id
        || retained.through_seq != draft.through_seq
        || retained.blocks != blocks
        || retained.source_set_sha256 != source_set_sha256
        || retained.created_at_ms != draft.created_at_ms
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    let payload = CompactionEventPayload {
        revision: compaction_revision_ref(&retained),
        source_set_sha256,
    };
    let event_matches = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM compaction_events
         WHERE event_id = ?1 AND compaction_id = ?2 AND branch_id = ?3
           AND version = ?4 AND event_kind = 'published'
           AND occurred_at_ms = ?5 AND payload_json = ?6)",
        params![
            event_id.to_string(),
            retained.compaction_id.to_string(),
            retained.branch_id.to_string(),
            u64_to_i64(retained.version)?,
            retained.created_at_ms,
            checked_json(&payload)?
        ],
        |row| row.get::<_, bool>(0),
    )?;
    if !event_matches {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(Some(retained))
}

fn insert_compaction_revision(
    transaction: &Transaction<'_>,
    record: &CompactionRevision,
    record_json: &str,
    event_id: EventId,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO compaction_revisions(
            compaction_id, version, previous_compaction_id, owner_id,
            profile_id, project_id, conversation_id, branch_id, through_seq,
            block_count, source_message_count, source_set_sha256,
            created_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            record.compaction_id.to_string(),
            u64_to_i64(record.version)?,
            record.previous.map(|prior| prior.compaction_id.to_string()),
            record.scope.owner_id.to_string(),
            record.scope.profile_id.map(|value| value.to_string()),
            record.scope.project_id.map(|value| value.to_string()),
            record.conversation_id.to_string(),
            record.branch_id.to_string(),
            u64_to_i64(record.through_seq)?,
            u64_to_i64(
                u64::try_from(record.blocks.len())
                    .map_err(|_| MemoryStoreError::InvalidInput("compaction block count"))?,
            )?,
            u64_to_i64(record.source_message_count)?,
            record.source_set_sha256.as_bytes().as_slice(),
            record.created_at_ms,
            record_json,
            record.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    for (ordinal, block) in record.blocks.iter().enumerate() {
        transaction.execute(
            "INSERT INTO compaction_blocks(
                compaction_id, ordinal, block_id, kind, fidelity,
                source_started_at_ms, source_ended_at_ms, source_set_sha256,
                record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                record.compaction_id.to_string(),
                i64::try_from(ordinal)
                    .map_err(|_| MemoryStoreError::InvalidInput("compaction block ordinal"))?,
                block.block_id.to_string(),
                encode_compaction_block_kind(block.kind),
                encode_compaction_fidelity(block.fidelity),
                block.source_started_at_ms,
                block.source_ended_at_ms,
                block.source_set_sha256.as_bytes().as_slice(),
                checked_compaction_json(block)?,
                block.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
    }
    let payload = CompactionEventPayload {
        revision: compaction_revision_ref(record),
        source_set_sha256: record.source_set_sha256,
    };
    transaction.execute(
        "INSERT INTO compaction_events(
            event_id, compaction_id, branch_id, version,
            event_kind, occurred_at_ms, payload_json
         ) VALUES (?1, ?2, ?3, ?4, 'published', ?5, ?6)",
        params![
            event_id.to_string(),
            record.compaction_id.to_string(),
            record.branch_id.to_string(),
            u64_to_i64(record.version)?,
            record.created_at_ms,
            checked_json(&payload)?,
        ],
    )?;
    Ok(())
}

fn load_compaction_revision(
    connection: &Connection,
    compaction_id: CompactionId,
) -> Result<CompactionRevision, MemoryStoreError> {
    let stored: StoredCompactionProjection = connection
        .query_row(
            "SELECT version, previous_compaction_id, owner_id, profile_id,
                    project_id, conversation_id, branch_id, through_seq,
                    block_count, source_message_count, source_set_sha256,
                    created_at_ms, record_json, integrity_sha256
             FROM compaction_revisions WHERE compaction_id = ?1",
            [compaction_id.to_string()],
            |row| {
                Ok(StoredCompactionProjection {
                    version: row.get(0)?,
                    previous_compaction_id: row.get(1)?,
                    owner_id: row.get(2)?,
                    profile_id: row.get(3)?,
                    project_id: row.get(4)?,
                    conversation_id: row.get(5)?,
                    branch_id: row.get(6)?,
                    through_seq: row.get(7)?,
                    block_count: row.get(8)?,
                    source_message_count: row.get(9)?,
                    source_set_sha256: row.get(10)?,
                    created_at_ms: row.get(11)?,
                    record_json: row.get(12)?,
                    integrity_sha256: row.get(13)?,
                })
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let mut record: CompactionRevision = serde_json::from_str(&stored.record_json)?;
    let stored_digest = decode_digest(&stored.integrity_sha256)?;
    if record.compaction_id != compaction_id
        || !record.compaction_id.is_v7()
        || record.version == 0
        || record.integrity_sha256 != stored_digest
        || digest_compaction_revision(&record)? != stored_digest
        || !record.advisory_only
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_compaction_record_shape(&record)?;
    verify_compaction_projection(connection, &record, &stored)?;
    let visible = collect_visible_branch_messages(
        connection,
        record.conversation_id,
        record.branch_id,
        record.through_seq,
    )?;
    let refs = visible
        .iter()
        .map(compaction_message_ref)
        .collect::<Vec<_>>();
    if visible.last().map(|message| message.seq) != Some(record.through_seq)
        || visible
            .iter()
            .map(|message| message.occurred_at_ms)
            .max()
            .is_none_or(|latest| latest > record.created_at_ms)
        || record.source_message_count
            != u64::try_from(refs.len()).map_err(|_| MemoryStoreError::IntegrityMismatch)?
        || digest_compaction_message_refs(&refs)? != record.source_set_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_compaction_blocks(connection, &record, &visible)?;
    verify_compaction_publication_event(connection, &record)?;
    // State is immutable; this assignment documents that no mutable projection
    // is applied to a compaction revision.
    record.advisory_only = true;
    Ok(record)
}

fn verify_compaction_record_shape(record: &CompactionRevision) -> Result<(), MemoryStoreError> {
    if validate_query_scope(&record.scope).is_err()
        || !record.compaction_id.is_v7()
        || record.version == 0
        || !record.conversation_id.is_v7()
        || !record.branch_id.is_v7()
        || record.scope.conversation_id != Some(record.conversation_id)
        || record.through_seq == 0
        || record.blocks.is_empty()
        || record.blocks.len() > MAX_COMPACTION_BLOCKS
        || record.source_message_count == 0
        || record.created_at_ms < 0
        || !record.advisory_only
        || record.previous.is_some_and(|previous| {
            !previous.compaction_id.is_v7()
                || previous.version == 0
                || previous.compaction_id == record.compaction_id
        })
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn verify_compaction_projection(
    connection: &Connection,
    record: &CompactionRevision,
    stored: &StoredCompactionProjection,
) -> Result<(), MemoryStoreError> {
    let previous_id = record.previous.map(|prior| prior.compaction_id.to_string());
    if stored.version != u64_to_i64(record.version)?
        || stored.previous_compaction_id != previous_id
        || stored.owner_id != record.scope.owner_id.to_string()
        || stored.profile_id != record.scope.profile_id.map(|value| value.to_string())
        || stored.project_id != record.scope.project_id.map(|value| value.to_string())
        || stored.conversation_id != record.conversation_id.to_string()
        || stored.branch_id != record.branch_id.to_string()
        || stored.through_seq != u64_to_i64(record.through_seq)?
        || stored.block_count
            != i64::try_from(record.blocks.len())
                .map_err(|_| MemoryStoreError::IntegrityMismatch)?
        || stored.source_message_count != u64_to_i64(record.source_message_count)?
        || decode_digest(&stored.source_set_sha256)? != record.source_set_sha256
        || stored.created_at_ms != record.created_at_ms
        || stored.record_json != checked_json(record)?
        || decode_digest(&stored.integrity_sha256)? != record.integrity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    ensure_conversation_scope(connection, record.conversation_id, &record.scope)?;
    let branch = load_branch_record(connection, record.branch_id)?;
    if branch.conversation_id != record.conversation_id {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    if let Some(previous) = record.previous {
        let prior = load_compaction_revision_shallow(connection, previous.compaction_id)?;
        if compaction_revision_ref(&prior) != previous
            || prior.branch_id != record.branch_id
            || prior.conversation_id != record.conversation_id
            || prior.scope != record.scope
            || prior.version.checked_add(1) != Some(record.version)
            || prior.through_seq > record.through_seq
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    } else if record.version != 1 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn load_compaction_revision_shallow(
    connection: &Connection,
    compaction_id: CompactionId,
) -> Result<CompactionRevision, MemoryStoreError> {
    let (record_json, stored_digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256
             FROM compaction_revisions WHERE compaction_id = ?1",
            [compaction_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: CompactionRevision = serde_json::from_str(&record_json)?;
    let stored_digest = decode_digest(&stored_digest)?;
    if record.compaction_id != compaction_id
        || record.integrity_sha256 != stored_digest
        || digest_compaction_revision(&record)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_compaction_record_shape(&record)?;
    Ok(record)
}

#[allow(clippy::too_many_lines)] // Keep stored projection and raw-source checks together.
fn verify_compaction_blocks(
    connection: &Connection,
    record: &CompactionRevision,
    visible: &[MessageRecord],
) -> Result<(), MemoryStoreError> {
    let visible_by_id = visible
        .iter()
        .map(|message| (message.message_id, message))
        .collect::<BTreeMap<_, _>>();
    let mut covered = BTreeSet::new();
    let mut block_ids = BTreeSet::new();
    let mut total_content_bytes = 0_usize;
    let mut statement = connection.prepare(
        "SELECT ordinal, block_id, kind, fidelity, source_started_at_ms,
                source_ended_at_ms, source_set_sha256, record_json,
                integrity_sha256
         FROM compaction_blocks WHERE compaction_id = ?1 ORDER BY ordinal",
    )?;
    let rows = statement
        .query_map([record.compaction_id.to_string()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Vec<u8>>(8)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.len() != record.blocks.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for (ordinal, row) in rows.iter().enumerate() {
        let expected = &record.blocks[ordinal];
        let stored_block: CompactionBlock = serde_json::from_str(&row.7)?;
        total_content_bytes = total_content_bytes
            .checked_add(expected.content.len())
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let source_ids = expected
            .sources
            .iter()
            .map(|source| source.message_id)
            .collect::<BTreeSet<_>>();
        let sources_are_sorted = expected
            .sources
            .windows(2)
            .all(|pair| (pair[0].seq, pair[0].message_id) < (pair[1].seq, pair[1].message_id));
        let source_started_at_ms = expected
            .sources
            .iter()
            .map(|source| source.occurred_at_ms)
            .min();
        let source_ended_at_ms = expected
            .sources
            .iter()
            .map(|source| source.occurred_at_ms)
            .max();
        if row.0 != i64::try_from(ordinal).map_err(|_| MemoryStoreError::IntegrityMismatch)?
            || !expected.block_id.is_v7()
            || !block_ids.insert(expected.block_id)
            || !valid_text(&expected.content, MAX_RECORD_BYTES)
            || expected.sources.is_empty()
            || expected.sources.len() > MAX_COMPACTION_SOURCES_PER_BLOCK
            || source_ids.len() != expected.sources.len()
            || !sources_are_sorted
            || source_started_at_ms != Some(expected.source_started_at_ms)
            || source_ended_at_ms != Some(expected.source_ended_at_ms)
            || row.1 != expected.block_id.to_string()
            || row.2 != encode_compaction_block_kind(expected.kind)
            || row.3 != encode_compaction_fidelity(expected.fidelity)
            || row.4 != expected.source_started_at_ms
            || row.5 != expected.source_ended_at_ms
            || decode_digest(&row.6)? != expected.source_set_sha256
            || stored_block != *expected
            || decode_digest(&row.8)? != expected.integrity_sha256
            || digest_compaction_block(expected)? != expected.integrity_sha256
            || digest_compaction_message_refs(&expected.sources)? != expected.source_set_sha256
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        if expected.fidelity == CompactionFidelity::Exact
            && (expected.sources.len() != 1
                || visible_by_id
                    .get(&expected.sources[0].message_id)
                    .is_none_or(|source| source.content != expected.content))
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        for source in &expected.sources {
            let raw = visible_by_id
                .get(&source.message_id)
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            if compaction_message_ref(raw) != *source {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            covered.insert(source.message_id);
        }
    }
    let visible_ids = visible
        .iter()
        .map(|message| message.message_id)
        .collect::<BTreeSet<_>>();
    if covered != visible_ids || total_content_bytes > MAX_COMPACTION_CONTENT_BYTES {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

const fn encode_compaction_block_kind(kind: CompactionBlockKind) -> &'static str {
    match kind {
        CompactionBlockKind::Instruction => "instruction",
        CompactionBlockKind::Goal => "goal",
        CompactionBlockKind::Decision => "decision",
        CompactionBlockKind::Evidence => "evidence",
        CompactionBlockKind::OpenLoop => "open_loop",
        CompactionBlockKind::Conversation => "conversation",
    }
}

const fn encode_compaction_fidelity(fidelity: CompactionFidelity) -> &'static str {
    match fidelity {
        CompactionFidelity::Exact => "exact",
        CompactionFidelity::Derived => "derived",
    }
}

fn validate_working_context_artifact_draft(
    draft: &WorkingContextArtifactDraft,
    event_id: EventId,
) -> Result<(), MemoryStoreError> {
    validate_query_scope(&draft.scope)?;
    validate_claim_applicability(&draft.scope, &draft.applicability)?;
    if !draft.artifact_id.is_v7()
        || !event_id.is_v7()
        || !valid_text(&draft.content, MAX_WORKING_CONTEXT_BYTES)
        || draft.sources.is_empty()
        || draft.sources.len() > MAX_WORKING_CONTEXT_SOURCES
        || draft.created_at_ms < 0
        || draft
            .expires_at_ms
            .is_some_and(|expires_at_ms| expires_at_ms <= draft.created_at_ms)
    {
        return Err(MemoryStoreError::InvalidInput(
            "working-context artifact draft",
        ));
    }
    let required_scope_is_present = match draft.kind {
        WorkingContextArtifactKind::ConversationArchive => draft.scope.conversation_id.is_some(),
        WorkingContextArtifactKind::ProjectCheckpoint => draft.scope.project_id.is_some(),
        WorkingContextArtifactKind::TaskCheckpoint => {
            draft.scope.conversation_id.is_some() && draft.applicability.task_id.is_some()
        }
        WorkingContextArtifactKind::RetrievalCache => true,
    };
    if !required_scope_is_present {
        return Err(MemoryStoreError::InvalidInput(
            "working-context artifact scope",
        ));
    }
    reject_secret(&draft.content)?;
    let mut identities = BTreeSet::new();
    for source in &draft.sources {
        if !valid_text(&source.source_id, 128)
            || source.version == Some(0)
            || !identities.insert((
                encode_working_context_source_domain(source.domain),
                source.source_id.as_str(),
                source.version,
                source.integrity_sha256,
            ))
        {
            return Err(MemoryStoreError::InvalidInput(
                "working-context artifact source",
            ));
        }
        reject_secret(&source.source_id)?;
        match source.domain {
            WorkingContextSourceDomain::Message | WorkingContextSourceDomain::Evidence
                if source.version.is_some() =>
            {
                return Err(MemoryStoreError::InvalidInput(
                    "working-context artifact source version",
                ));
            }
            WorkingContextSourceDomain::Compaction | WorkingContextSourceDomain::Capsule
                if source.version.is_none() =>
            {
                return Err(MemoryStoreError::InvalidInput(
                    "working-context artifact source version",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_working_context_lookup(
    artifact_id: WorkingContextArtifactId,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
    applicable_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    validate_query_scope(scope)?;
    validate_claim_applicability(scope, applicability)?;
    if !artifact_id.is_v7() || applicable_at_ms < 0 {
        return Err(MemoryStoreError::InvalidInput(
            "working-context artifact lookup",
        ));
    }
    Ok(())
}

fn validate_working_context_transition(
    authorizing_owner_id: OwnerId,
    transition: &WorkingContextArtifactTransition,
) -> Result<(), MemoryStoreError> {
    if !authorizing_owner_id.is_v7()
        || !transition.artifact_id.is_v7()
        || !transition.event_id.is_v7()
        || transition.occurred_at_ms < 0
        || transition.expected_status == transition.new_status
        || !valid_working_context_transition(transition.expected_status, transition.new_status)
    {
        return Err(MemoryStoreError::InvalidInput(
            "working-context artifact transition",
        ));
    }
    Ok(())
}

const fn valid_working_context_transition(
    from: WorkingContextArtifactStatus,
    to: WorkingContextArtifactStatus,
) -> bool {
    match from {
        WorkingContextArtifactStatus::Active => matches!(
            to,
            WorkingContextArtifactStatus::Expired
                | WorkingContextArtifactStatus::Evicted
                | WorkingContextArtifactStatus::Corrupt
                | WorkingContextArtifactStatus::Deleted
        ),
        WorkingContextArtifactStatus::Expired
        | WorkingContextArtifactStatus::Evicted
        | WorkingContextArtifactStatus::Corrupt => {
            matches!(to, WorkingContextArtifactStatus::Deleted)
        }
        WorkingContextArtifactStatus::Deleted => false,
    }
}

fn canonicalize_working_context_sources(sources: &mut [WorkingContextSourceRef]) {
    sources.sort_by(|left, right| {
        (
            encode_working_context_source_domain(left.domain),
            left.source_id.as_str(),
            left.version,
            left.integrity_sha256,
        )
            .cmp(&(
                encode_working_context_source_domain(right.domain),
                right.source_id.as_str(),
                right.version,
                right.integrity_sha256,
            ))
    });
}

fn digest_working_context_sources(
    sources: &[WorkingContextSourceRef],
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&("working-context-source-set-v1", sources))
}

fn digest_working_context_artifact(
    record: &WorkingContextArtifact,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "working-context-artifact-v1",
        record.artifact_id,
        &record.scope,
        &record.applicability,
        record.kind,
        &record.sources,
        record.source_set_sha256,
        record.content_sha256,
        record.compressed_sha256,
        record.original_utf8_bytes,
        record.compressed_bytes,
        record.created_at_ms,
        record.expires_at_ms,
    ))
}

fn deterministic_gzip(content: &[u8]) -> Result<Vec<u8>, MemoryStoreError> {
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::new(WORKING_CONTEXT_GZIP_LEVEL));
    encoder.write_all(content)?;
    let compressed = encoder.finish()?;
    if compressed.len() > MAX_WORKING_CONTEXT_COMPRESSED_BYTES {
        return Err(MemoryStoreError::InvalidInput(
            "working-context compressed size",
        ));
    }
    Ok(compressed)
}

const fn encode_working_context_artifact_kind(kind: WorkingContextArtifactKind) -> &'static str {
    match kind {
        WorkingContextArtifactKind::ConversationArchive => "conversation_archive",
        WorkingContextArtifactKind::ProjectCheckpoint => "project_checkpoint",
        WorkingContextArtifactKind::TaskCheckpoint => "task_checkpoint",
        WorkingContextArtifactKind::RetrievalCache => "retrieval_cache",
    }
}

const fn encode_working_context_status(status: WorkingContextArtifactStatus) -> &'static str {
    match status {
        WorkingContextArtifactStatus::Active => "active",
        WorkingContextArtifactStatus::Expired => "expired",
        WorkingContextArtifactStatus::Evicted => "evicted",
        WorkingContextArtifactStatus::Corrupt => "corrupt",
        WorkingContextArtifactStatus::Deleted => "deleted",
    }
}

fn decode_working_context_status(
    status: &str,
) -> Result<WorkingContextArtifactStatus, MemoryStoreError> {
    match status {
        "active" => Ok(WorkingContextArtifactStatus::Active),
        "expired" => Ok(WorkingContextArtifactStatus::Expired),
        "evicted" => Ok(WorkingContextArtifactStatus::Evicted),
        "corrupt" => Ok(WorkingContextArtifactStatus::Corrupt),
        "deleted" => Ok(WorkingContextArtifactStatus::Deleted),
        _ => Err(MemoryStoreError::InvalidStoredValue(
            "working-context artifact status",
        )),
    }
}

const fn encode_working_context_source_domain(domain: WorkingContextSourceDomain) -> &'static str {
    match domain {
        WorkingContextSourceDomain::Message => "message",
        WorkingContextSourceDomain::Compaction => "compaction",
        WorkingContextSourceDomain::Capsule => "capsule",
        WorkingContextSourceDomain::Evidence => "evidence",
    }
}

fn verify_working_context_sources(
    connection: &Connection,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
    sources: &[WorkingContextSourceRef],
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    if sources.is_empty() || sources.len() > MAX_WORKING_CONTEXT_SOURCES {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let mut canonical = sources.to_vec();
    canonicalize_working_context_sources(&mut canonical);
    if canonical != sources {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for source in sources {
        match source.domain {
            WorkingContextSourceDomain::Message => {
                if source.version.is_some() {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                let message = load_message(connection, parse_message_id(&source.source_id)?)?;
                if message.integrity_sha256 != source.integrity_sha256
                    || scope.conversation_id != Some(message.conversation_id)
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                ensure_conversation_scope(connection, message.conversation_id, scope)?;
                if let Some(branch_id) = applicability.branch_id
                    && !message_is_visible_on_branch(
                        connection,
                        message.conversation_id,
                        branch_id,
                        &message,
                    )?
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
            }
            WorkingContextSourceDomain::Compaction => {
                let version = source.version.ok_or(MemoryStoreError::IntegrityMismatch)?;
                let compaction =
                    load_compaction_revision(connection, parse_compaction_id(&source.source_id)?)?;
                if compaction.version != version
                    || compaction.integrity_sha256 != source.integrity_sha256
                    || compaction.scope != *scope
                    || applicability
                        .branch_id
                        .is_some_and(|branch_id| branch_id != compaction.branch_id)
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
            }
            WorkingContextSourceDomain::Capsule => {
                let version = source.version.ok_or(MemoryStoreError::IntegrityMismatch)?;
                let capsule = load_capsule_by_id(connection, parse_capsule_id(&source.source_id)?)?;
                if capsule.version != version
                    || capsule.integrity_sha256 != source.integrity_sha256
                    || capsule.scope != *scope
                    || applicability.task_id != Some(capsule.task_state.task_id)
                    || applicability.workspace_revision.as_deref()
                        != Some(capsule.task_state.workspace_revision.as_str())
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                verify_capsule_evidence(&capsule.task_state, evidence)?;
            }
            WorkingContextSourceDomain::Evidence => {
                if source.version.is_some() || source.source_id != source.integrity_sha256.to_hex()
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                evidence.verify(source.integrity_sha256)?;
            }
        }
    }
    Ok(())
}

fn message_is_visible_on_branch(
    connection: &Connection,
    conversation_id: ConversationId,
    branch_id: BranchId,
    message: &MessageRecord,
) -> Result<bool, MemoryStoreError> {
    let mut current_branch_id = branch_id;
    let mut cutoff = u64::MAX;
    let mut seen = BTreeSet::new();
    for _ in 0..128 {
        if !seen.insert(current_branch_id) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let branch = load_branch_record(connection, current_branch_id)?;
        if branch.conversation_id != conversation_id {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        if message.branch_id == current_branch_id {
            return Ok(message.seq <= cutoff);
        }
        match (branch.parent_branch_id, branch.forked_from_message_id) {
            (None, None) => return Ok(false),
            (Some(parent_branch_id), Some(forked_from_message_id)) => {
                let fork = load_message(connection, forked_from_message_id)?;
                if fork.conversation_id != conversation_id || fork.branch_id != parent_branch_id {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                current_branch_id = parent_branch_id;
                cutoff = fork.seq;
            }
            _ => return Err(MemoryStoreError::IntegrityMismatch),
        }
    }
    Err(MemoryStoreError::InvalidStoredValue("branch depth"))
}

fn insert_working_context_artifact(
    transaction: &Transaction<'_>,
    record: &WorkingContextArtifact,
    event_id: EventId,
) -> Result<(), MemoryStoreError> {
    let record_json = checked_json(record)?;
    transaction.execute(
        "INSERT INTO working_context_artifacts(
            artifact_id, owner_id, profile_id, project_id, conversation_id,
            task_id, branch_id, workspace_revision, kind, source_set_sha256,
            content_sha256, compressed_sha256, original_utf8_bytes,
            compressed_bytes, created_at_ms, expires_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        params![
            record.artifact_id.to_string(),
            record.scope.owner_id.to_string(),
            record.scope.profile_id.map(|value| value.to_string()),
            record.scope.project_id.map(|value| value.to_string()),
            record.scope.conversation_id.map(|value| value.to_string()),
            record.applicability.task_id.map(|value| value.to_string()),
            record.applicability.branch_id.map(|value| value.to_string()),
            record.applicability.workspace_revision,
            encode_working_context_artifact_kind(record.kind),
            record.source_set_sha256.as_bytes().as_slice(),
            record.content_sha256.as_bytes().as_slice(),
            record.compressed_sha256.as_bytes().as_slice(),
            u64_to_i64(record.original_utf8_bytes)?,
            u64_to_i64(record.compressed_bytes)?,
            record.created_at_ms,
            record.expires_at_ms,
            record_json,
            record.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    for (ordinal, source) in record.sources.iter().enumerate() {
        transaction.execute(
            "INSERT INTO working_context_artifact_sources(
                artifact_id, ordinal, domain, source_id, version, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.artifact_id.to_string(),
                i64::try_from(ordinal).map_err(|_| {
                    MemoryStoreError::InvalidInput("working-context source ordinal")
                })?,
                encode_working_context_source_domain(source.domain),
                source.source_id,
                source.version.map(u64_to_i64).transpose()?,
                source.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
    }
    transaction.execute(
        "INSERT INTO working_context_artifact_heads(artifact_id, status, updated_at_ms)
         VALUES (?1, 'active', ?2)",
        params![record.artifact_id.to_string(), record.created_at_ms],
    )?;
    let payload = WorkingContextArtifactEventPayload {
        artifact_id: record.artifact_id,
        integrity_sha256: record.integrity_sha256,
        prior_status: None,
        status: WorkingContextArtifactStatus::Active,
    };
    transaction.execute(
        "INSERT INTO working_context_artifact_events(
            event_id, artifact_id, event_kind, occurred_at_ms, payload_json
         ) VALUES (?1, ?2, 'published', ?3, ?4)",
        params![
            event_id.to_string(),
            record.artifact_id.to_string(),
            record.created_at_ms,
            checked_json(&payload)?,
        ],
    )?;
    Ok(())
}

fn load_working_context_artifact(
    connection: &Connection,
    artifact_id: WorkingContextArtifactId,
) -> Result<WorkingContextArtifact, MemoryStoreError> {
    let stored: StoredWorkingContextProjection = connection
        .query_row(
            "SELECT a.owner_id, a.profile_id, a.project_id, a.conversation_id,
                    a.task_id, a.branch_id, a.workspace_revision, a.kind,
                    a.source_set_sha256, a.content_sha256, a.compressed_sha256,
                    a.original_utf8_bytes, a.compressed_bytes, a.created_at_ms,
                    a.expires_at_ms, a.record_json, a.integrity_sha256,
                    h.status, h.updated_at_ms
             FROM working_context_artifacts a
             JOIN working_context_artifact_heads h ON h.artifact_id = a.artifact_id
             WHERE a.artifact_id = ?1",
            [artifact_id.to_string()],
            |row| {
                Ok(StoredWorkingContextProjection {
                    owner_id: row.get(0)?,
                    profile_id: row.get(1)?,
                    project_id: row.get(2)?,
                    conversation_id: row.get(3)?,
                    task_id: row.get(4)?,
                    branch_id: row.get(5)?,
                    workspace_revision: row.get(6)?,
                    kind: row.get(7)?,
                    source_set_sha256: row.get(8)?,
                    content_sha256: row.get(9)?,
                    compressed_sha256: row.get(10)?,
                    original_utf8_bytes: row.get(11)?,
                    compressed_bytes: row.get(12)?,
                    created_at_ms: row.get(13)?,
                    expires_at_ms: row.get(14)?,
                    record_json: row.get(15)?,
                    integrity_sha256: row.get(16)?,
                    status: row.get(17)?,
                    status_updated_at_ms: row.get(18)?,
                })
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let mut record: WorkingContextArtifact = serde_json::from_str(&stored.record_json)?;
    let immutable_status = record.status;
    let stored_digest = decode_digest(&stored.integrity_sha256)?;
    if record.artifact_id != artifact_id
        || !record.artifact_id.is_v7()
        || immutable_status != WorkingContextArtifactStatus::Active
        || record.integrity_sha256 != stored_digest
        || digest_working_context_artifact(&record)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_working_context_record_shape(&record)?;
    verify_working_context_projection(connection, &record, &stored)?;
    record.status = decode_working_context_status(&stored.status)?;
    Ok(record)
}

fn verify_working_context_record_shape(
    record: &WorkingContextArtifact,
) -> Result<(), MemoryStoreError> {
    let required_scope_is_present = match record.kind {
        WorkingContextArtifactKind::ConversationArchive => record.scope.conversation_id.is_some(),
        WorkingContextArtifactKind::ProjectCheckpoint => record.scope.project_id.is_some(),
        WorkingContextArtifactKind::TaskCheckpoint => {
            record.scope.conversation_id.is_some() && record.applicability.task_id.is_some()
        }
        WorkingContextArtifactKind::RetrievalCache => true,
    };
    let mut canonical_sources = record.sources.clone();
    canonicalize_working_context_sources(&mut canonical_sources);
    let source_identities = record
        .sources
        .iter()
        .map(|source| {
            (
                encode_working_context_source_domain(source.domain),
                source.source_id.as_str(),
                source.version,
                source.integrity_sha256,
            )
        })
        .collect::<BTreeSet<_>>();
    let invalid_source = record.sources.iter().any(|source| {
        !valid_text(&source.source_id, 128)
            || reject_secret(&source.source_id).is_err()
            || source.version == Some(0)
            || matches!(
                source.domain,
                WorkingContextSourceDomain::Message | WorkingContextSourceDomain::Evidence
            ) && source.version.is_some()
            || matches!(
                source.domain,
                WorkingContextSourceDomain::Compaction | WorkingContextSourceDomain::Capsule
            ) && source.version.is_none()
    });
    if validate_query_scope(&record.scope).is_err()
        || validate_claim_applicability(&record.scope, &record.applicability).is_err()
        || !record.artifact_id.is_v7()
        || record.status != WorkingContextArtifactStatus::Active
        || record.sources.is_empty()
        || record.sources.len() > MAX_WORKING_CONTEXT_SOURCES
        || source_identities.len() != record.sources.len()
        || canonical_sources != record.sources
        || invalid_source
        || digest_working_context_sources(&record.sources)? != record.source_set_sha256
        || record.original_utf8_bytes == 0
        || record.original_utf8_bytes
            > u64::try_from(MAX_WORKING_CONTEXT_BYTES)
                .map_err(|_| MemoryStoreError::IntegrityMismatch)?
        || record.compressed_bytes == 0
        || record.compressed_bytes
            > u64::try_from(MAX_WORKING_CONTEXT_COMPRESSED_BYTES)
                .map_err(|_| MemoryStoreError::IntegrityMismatch)?
        || record.created_at_ms < 0
        || record
            .expires_at_ms
            .is_some_and(|expires_at_ms| expires_at_ms <= record.created_at_ms)
        || !required_scope_is_present
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn verify_working_context_projection(
    connection: &Connection,
    record: &WorkingContextArtifact,
    stored: &StoredWorkingContextProjection,
) -> Result<(), MemoryStoreError> {
    if stored.owner_id != record.scope.owner_id.to_string()
        || stored.profile_id != record.scope.profile_id.map(|value| value.to_string())
        || stored.project_id != record.scope.project_id.map(|value| value.to_string())
        || stored.conversation_id != record.scope.conversation_id.map(|value| value.to_string())
        || stored.task_id != record.applicability.task_id.map(|value| value.to_string())
        || stored.branch_id
            != record
                .applicability
                .branch_id
                .map(|value| value.to_string())
        || stored.workspace_revision != record.applicability.workspace_revision
        || stored.kind != encode_working_context_artifact_kind(record.kind)
        || decode_digest(&stored.source_set_sha256)? != record.source_set_sha256
        || decode_digest(&stored.content_sha256)? != record.content_sha256
        || decode_digest(&stored.compressed_sha256)? != record.compressed_sha256
        || stored.original_utf8_bytes != u64_to_i64(record.original_utf8_bytes)?
        || stored.compressed_bytes != u64_to_i64(record.compressed_bytes)?
        || stored.created_at_ms != record.created_at_ms
        || stored.expires_at_ms != record.expires_at_ms
        || stored.record_json != checked_json(record)?
        || decode_digest(&stored.integrity_sha256)? != record.integrity_sha256
        || stored.status_updated_at_ms < record.created_at_ms
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let sources = load_working_context_sources(connection, record.artifact_id)?;
    if sources != record.sources
        || digest_working_context_sources(&sources)? != record.source_set_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_working_context_event_chain(connection, record, stored)
}

fn load_working_context_sources(
    connection: &Connection,
    artifact_id: WorkingContextArtifactId,
) -> Result<Vec<WorkingContextSourceRef>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT ordinal, domain, source_id, version, integrity_sha256
         FROM working_context_artifact_sources
         WHERE artifact_id = ?1 ORDER BY ordinal",
    )?;
    let rows = statement.query_map([artifact_id.to_string()], |row| {
        let ordinal: i64 = row.get(0)?;
        let domain: String = row.get(1)?;
        let source_id: String = row.get(2)?;
        let version = row
            .get::<_, Option<i64>>(3)?
            .map(|value| i64_to_u64(value, "working-context source version"))
            .transpose()?;
        let digest = sql_digest(row.get(4)?, 4)?;
        Ok((ordinal, domain, source_id, version, digest))
    })?;
    let mut sources = Vec::new();
    for row in rows {
        let (ordinal, domain, source_id, version, integrity_sha256) = row?;
        if ordinal
            != i64::try_from(sources.len()).map_err(|_| MemoryStoreError::IntegrityMismatch)?
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let domain = match domain.as_str() {
            "message" => WorkingContextSourceDomain::Message,
            "compaction" => WorkingContextSourceDomain::Compaction,
            "capsule" => WorkingContextSourceDomain::Capsule,
            "evidence" => WorkingContextSourceDomain::Evidence,
            _ => {
                return Err(MemoryStoreError::InvalidStoredValue(
                    "working-context source domain",
                ));
            }
        };
        sources.push(WorkingContextSourceRef {
            domain,
            source_id,
            version,
            integrity_sha256,
        });
    }
    Ok(sources)
}

fn verify_working_context_event_chain(
    connection: &Connection,
    record: &WorkingContextArtifact,
    stored: &StoredWorkingContextProjection,
) -> Result<(), MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT event_id, event_kind, occurred_at_ms, payload_json
         FROM working_context_artifact_events
         WHERE artifact_id = ?1 ORDER BY event_seq",
    )?;
    let events = statement
        .query_map([record.artifact_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let Some(first) = events.first() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let mut current = WorkingContextArtifactStatus::Active;
    let mut prior_event_time = record.created_at_ms;
    for (index, (event_id, event_kind, occurred_at_ms, payload_json)) in events.iter().enumerate() {
        let event_id = parse_event_id(event_id)?;
        let payload: WorkingContextArtifactEventPayload = serde_json::from_str(payload_json)?;
        let expected_kind = if index == 0 {
            "published"
        } else {
            encode_working_context_status(payload.status)
        };
        if !event_id.is_v7()
            || *occurred_at_ms < record.created_at_ms
            || *occurred_at_ms < prior_event_time
            || event_kind != expected_kind
            || payload.artifact_id != record.artifact_id
            || payload.integrity_sha256 != record.integrity_sha256
            || index == 0
                && (payload.prior_status.is_some()
                    || payload.status != WorkingContextArtifactStatus::Active
                    || *occurred_at_ms != record.created_at_ms)
            || index > 0
                && (payload.prior_status != Some(current)
                    || !valid_working_context_transition(current, payload.status))
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        current = payload.status;
        prior_event_time = *occurred_at_ms;
    }
    let projected = decode_working_context_status(&stored.status)?;
    if first.1 != "published"
        || current != projected
        || events.last().map(|event| event.2) != Some(stored.status_updated_at_ms)
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn read_working_context_content(
    record: &WorkingContextArtifact,
    evidence: &EvidenceStore,
) -> Result<String, MemoryStoreError> {
    if record.original_utf8_bytes == 0
        || record.original_utf8_bytes
            > u64::try_from(MAX_WORKING_CONTEXT_BYTES)
                .map_err(|_| MemoryStoreError::InvalidStoredValue("working-context size"))?
        || record.compressed_bytes == 0
        || record.compressed_bytes
            > u64::try_from(MAX_WORKING_CONTEXT_COMPRESSED_BYTES)
                .map_err(|_| MemoryStoreError::InvalidStoredValue("working-context size"))?
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let receipt = evidence.verify(record.compressed_sha256)?;
    if receipt.bytes != record.compressed_bytes {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let compressed = fs::read(receipt.path)?;
    if compressed.len() != usize::try_from(record.compressed_bytes).unwrap_or(usize::MAX)
        || compressed.len() < 18
        || compressed[..10] != [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let cursor = std::io::Cursor::new(compressed.as_slice());
    let mut decoder = GzDecoder::new(cursor);
    let header = decoder
        .header()
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if header.mtime() != 0
        || header.operating_system() != 255
        || header.filename().is_some()
        || header.comment().is_some()
        || header.extra().is_some()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let bounded = record
        .original_utf8_bytes
        .checked_add(1)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let mut output_bytes = Vec::with_capacity(
        usize::try_from(record.original_utf8_bytes).unwrap_or(MAX_WORKING_CONTEXT_BYTES),
    );
    decoder
        .by_ref()
        .take(bounded)
        .read_to_end(&mut output_bytes)?;
    // A second read drives trailer verification even when the declared length
    // was reached exactly.
    let mut extra = [0_u8; 1];
    let trailing_decoded = decoder.read(&mut extra)?;
    let inner = decoder.into_inner();
    if trailing_decoded != 0
        || inner.position()
            != u64::try_from(inner.get_ref().len())
                .map_err(|_| MemoryStoreError::IntegrityMismatch)?
        || output_bytes.len() != usize::try_from(record.original_utf8_bytes).unwrap_or(usize::MAX)
        || Sha256Digest::hash(&output_bytes) != record.content_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    String::from_utf8(output_bytes)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("working-context UTF-8"))
}

fn load_capsule_by_id(
    connection: &Connection,
    capsule_id: CapsuleId,
) -> Result<CapsuleHead, MemoryStoreError> {
    let (record_json, stored_digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM capsules WHERE capsule_id = ?1",
            [capsule_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: CapsuleHead = serde_json::from_str(&record_json)?;
    let stored_digest = decode_digest(&stored_digest)?;
    if record.capsule_id != capsule_id
        || record.integrity_sha256 != stored_digest
        || digest_capsule_record(&record)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_capsule_projection(connection, &record)?;
    Ok(record)
}

fn validate_hot_topic_manifest_request(
    request: &HotTopicManifestRequest,
) -> Result<(), MemoryStoreError> {
    validate_query_scope(&request.scope)?;
    validate_claim_applicability(&request.scope, &request.applicability)?;
    if request.applicable_at_ms < 0
        || request.maximum_entries == 0
        || request.maximum_entries > MAX_HOT_TOPIC_MANIFEST_ENTRIES
        || request.maximum_utf8_bytes == 0
        || request.maximum_utf8_bytes > MAX_HOT_TOPIC_MANIFEST_BYTES
    {
        return Err(MemoryStoreError::InvalidInput("hot topic manifest request"));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // Keep the pre-ranking privacy filter and rank order auditable.
fn hot_topic_candidates(
    connection: &Connection,
    request: &HotTopicManifestRequest,
) -> Result<(u64, Vec<HotTopicCandidate>), MemoryStoreError> {
    let profile_id = request.scope.profile_id.map(|value| value.to_string());
    let project_id = request.scope.project_id.map(|value| value.to_string());
    let conversation_id = request.scope.conversation_id.map(|value| value.to_string());
    let task_id = request.applicability.task_id.map(|value| value.to_string());
    let branch_id = request
        .applicability
        .branch_id
        .map(|value| value.to_string());
    let workspace_revision = request.applicability.workspace_revision.as_deref();
    let candidate_count: i64 = connection.query_row(
        "SELECT COUNT(*)
         FROM memory_topics t
         JOIN memory_heads h ON h.memory_id = t.current_memory_id
         JOIN memory_versions v
           ON v.memory_id = t.current_memory_id
          AND v.version = t.current_memory_version
         WHERE t.lifecycle = 'current'
           AND h.current_version = t.current_memory_version
           AND h.admission = 'recallable'
           AND h.lifecycle = 'current'
           AND h.verification <> 'disputed'
           AND v.owner_id = ?1
           AND (v.profile_id IS NULL OR v.profile_id = ?2)
           AND (v.project_id IS NULL OR v.project_id = ?3)
           AND (v.conversation_id IS NULL OR v.project_id IS ?3)
           AND (v.conversation_id IS NULL OR v.conversation_id = ?4)
           AND (v.task_id IS NULL OR v.task_id = ?5)
           AND (v.branch_id IS NULL OR v.branch_id = ?6)
           AND (v.workspace_revision IS NULL OR v.workspace_revision = ?7)
           AND (v.valid_from_ms IS NULL OR v.valid_from_ms <= ?8)
           AND (v.valid_until_ms IS NULL OR v.valid_until_ms > ?8)
           AND (v.expires_at_ms IS NULL OR v.expires_at_ms > ?8)",
        params![
            request.scope.owner_id.to_string(),
            profile_id,
            project_id,
            conversation_id,
            task_id,
            branch_id,
            workspace_revision,
            request.applicable_at_ms,
        ],
        |row| row.get(0),
    )?;
    let candidate_count = i64_to_u64(candidate_count, "hot topic candidate count")?;

    let mut statement = connection.prepare(
        "SELECT t.topic_id
         FROM memory_topics t
         JOIN memory_heads h ON h.memory_id = t.current_memory_id
         JOIN memory_versions v
           ON v.memory_id = t.current_memory_id
          AND v.version = t.current_memory_version
         WHERE t.lifecycle = 'current'
           AND h.current_version = t.current_memory_version
           AND h.admission = 'recallable'
           AND h.lifecycle = 'current'
           AND h.verification <> 'disputed'
           AND v.owner_id = ?1
           AND (v.profile_id IS NULL OR v.profile_id = ?2)
           AND (v.project_id IS NULL OR v.project_id = ?3)
           AND (v.conversation_id IS NULL OR v.project_id IS ?3)
           AND (v.conversation_id IS NULL OR v.conversation_id = ?4)
           AND (v.task_id IS NULL OR v.task_id = ?5)
           AND (v.branch_id IS NULL OR v.branch_id = ?6)
           AND (v.workspace_revision IS NULL OR v.workspace_revision = ?7)
           AND (v.valid_from_ms IS NULL OR v.valid_from_ms <= ?8)
           AND (v.valid_until_ms IS NULL OR v.valid_until_ms > ?8)
           AND (v.expires_at_ms IS NULL OR v.expires_at_ms > ?8)
         ORDER BY
           ((v.profile_id IS NOT NULL) + (v.project_id IS NOT NULL)
             + (v.conversation_id IS NOT NULL) + (v.task_id IS NOT NULL)) DESC,
           CASE v.authority
             WHEN 'owner_correction' THEN 0
             WHEN 'owner_explicit' THEN 1
             WHEN 'controller_observed' THEN 2
             WHEN 'model_proposal' THEN 3
             ELSE 4
           END,
           t.explicit_owner DESC, t.recurrence_count DESC,
           t.last_reinforced_at_ms DESC, t.topic_key, t.topic_id
         LIMIT ?9",
    )?;
    let rows = statement.query_map(
        params![
            request.scope.owner_id.to_string(),
            profile_id,
            project_id,
            conversation_id,
            task_id,
            branch_id,
            workspace_revision,
            request.applicable_at_ms,
            i64::from(request.maximum_entries),
        ],
        |row| row.get::<_, String>(0),
    )?;
    let mut candidates = Vec::new();
    for row in rows {
        let topic = load_memory_topic(connection, parse_memory_topic_id(&row?)?)?;
        let memory = current_topic_memory(connection, &topic)?;
        if memory.state.is_recallable()
            && scope_allows_memory(&request.scope, &request.applicability, &memory)
            && memory_is_applicable(&memory, request.applicable_at_ms)
            && memory_derivation_is_current(connection, &memory, 0)?
        {
            candidates.push(HotTopicCandidate {
                scope_distance: scope_distance(
                    &request.scope,
                    &request.applicability,
                    &memory.scope,
                    &memory.applicability,
                ),
                topic,
                memory,
            });
        }
    }
    Ok((candidate_count, candidates))
}

fn assemble_hot_topic_manifest(
    request: &HotTopicManifestRequest,
    candidate_entry_count: u64,
    candidates: Vec<HotTopicCandidate>,
) -> Result<HotTopicManifest, MemoryStoreError> {
    let mut entries = Vec::new();
    let mut rendered_index = String::new();
    let maximum_bytes = usize::try_from(request.maximum_utf8_bytes)
        .map_err(|_| MemoryStoreError::InvalidInput("hot topic byte limit"))?;
    for candidate in candidates {
        let entry = HotTopicManifestEntry {
            topic_id: candidate.topic.topic_id,
            topic_key: candidate.topic.topic_key,
            topic_integrity_sha256: candidate.topic.integrity_sha256,
            memory: candidate.topic.current_memory,
            kind: candidate.memory.kind,
            scope_kind: candidate.memory.scope_kind,
            authority: candidate.memory.authority,
            verification: candidate.memory.state.verification,
            scope_distance: candidate.scope_distance,
            recurrence_count: candidate.topic.recurrence_count,
            last_reinforced_at_ms: candidate.topic.last_reinforced_at_ms,
        };
        let line = render_hot_topic_manifest_entry(&entry);
        if rendered_index.len().saturating_add(line.len()) > maximum_bytes {
            break;
        }
        rendered_index.push_str(&line);
        entries.push(entry);
    }
    let entry_count = u64::try_from(entries.len())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("hot topic entry count"))?;
    let omitted_entry_count = candidate_entry_count
        .checked_sub(entry_count)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let rendered_utf8_bytes = u32::try_from(rendered_index.len())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("hot topic rendered size"))?;
    let source_set_sha256 = digest_hot_topic_source_set(&entries)?;
    let mut manifest = HotTopicManifest {
        scope: request.scope.clone(),
        applicability: request.applicability.clone(),
        applicable_at_ms: request.applicable_at_ms,
        maximum_entries: request.maximum_entries,
        maximum_utf8_bytes: request.maximum_utf8_bytes,
        entries,
        candidate_entry_count,
        omitted_entry_count,
        rendered_index,
        rendered_utf8_bytes,
        source_set_sha256,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        advisory_only: true,
    };
    manifest.integrity_sha256 = digest_hot_topic_manifest(&manifest)?;
    Ok(manifest)
}

fn hot_topic_manifest_entry(
    topic: &MemoryTopic,
    memory: &MemoryRecord,
    manifest: &HotTopicManifest,
) -> HotTopicManifestEntry {
    HotTopicManifestEntry {
        topic_id: topic.topic_id,
        topic_key: topic.topic_key.clone(),
        topic_integrity_sha256: topic.integrity_sha256,
        memory: topic.current_memory,
        kind: memory.kind,
        scope_kind: memory.scope_kind,
        authority: memory.authority,
        verification: memory.state.verification,
        scope_distance: scope_distance(
            &manifest.scope,
            &manifest.applicability,
            &memory.scope,
            &memory.applicability,
        ),
        recurrence_count: topic.recurrence_count,
        last_reinforced_at_ms: topic.last_reinforced_at_ms,
    }
}

fn render_hot_topic_manifest_entry(entry: &HotTopicManifestEntry) -> String {
    format!(
        "topic={} topic_id={} topic_digest={} memory_id={} version={} memory_digest={} kind={} scope={} authority={} verification={} recurrence={}\n",
        entry.topic_key,
        entry.topic_id,
        entry.topic_integrity_sha256,
        entry.memory.memory_id,
        entry.memory.version,
        entry.memory.integrity_sha256,
        encode_memory_kind(entry.kind),
        encode_memory_scope(entry.scope_kind),
        encode_memory_authority(entry.authority),
        encode_verification(entry.verification),
        entry.recurrence_count,
    )
}

fn digest_hot_topic_source_set(
    entries: &[HotTopicManifestEntry],
) -> Result<Sha256Digest, MemoryStoreError> {
    let handles = entries
        .iter()
        .map(|entry| (entry.topic_id, entry.topic_integrity_sha256, entry.memory))
        .collect::<Vec<_>>();
    digest_json(&("hot-topic-manifest-source-set-v1", handles))
}

fn digest_hot_topic_manifest(
    manifest: &HotTopicManifest,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "hot-topic-manifest-v1",
        &manifest.scope,
        &manifest.applicability,
        manifest.applicable_at_ms,
        manifest.maximum_entries,
        manifest.maximum_utf8_bytes,
        &manifest.entries,
        manifest.candidate_entry_count,
        manifest.omitted_entry_count,
        &manifest.rendered_index,
        manifest.rendered_utf8_bytes,
        manifest.source_set_sha256,
        manifest.advisory_only,
    ))
}

fn verify_hot_topic_manifest(manifest: &HotTopicManifest) -> Result<(), MemoryStoreError> {
    validate_hot_topic_manifest_request(&HotTopicManifestRequest {
        scope: manifest.scope.clone(),
        applicability: manifest.applicability.clone(),
        applicable_at_ms: manifest.applicable_at_ms,
        maximum_entries: manifest.maximum_entries,
        maximum_utf8_bytes: manifest.maximum_utf8_bytes,
    })
    .map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    let entries_len =
        u64::try_from(manifest.entries.len()).map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    let mut rendered = String::new();
    let mut topics = BTreeSet::new();
    for entry in &manifest.entries {
        if !entry.topic_id.is_v7()
            || !valid_topic_key(&entry.topic_key)
            || !valid_memory_revision_ref(entry.memory)
            || entry.recurrence_count == 0
            || entry.last_reinforced_at_ms < 0
            || !topics.insert(entry.topic_id)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        rendered.push_str(&render_hot_topic_manifest_entry(entry));
    }
    if !manifest.advisory_only
        || manifest.entries.len()
            > usize::try_from(manifest.maximum_entries)
                .map_err(|_| MemoryStoreError::IntegrityMismatch)?
        || manifest.candidate_entry_count < entries_len
        || manifest.omitted_entry_count != manifest.candidate_entry_count - entries_len
        || manifest.rendered_index != rendered
        || usize::try_from(manifest.rendered_utf8_bytes)
            .map_err(|_| MemoryStoreError::IntegrityMismatch)?
            != rendered.len()
        || manifest.rendered_utf8_bytes > manifest.maximum_utf8_bytes
        || manifest.source_set_sha256 != digest_hot_topic_source_set(&manifest.entries)?
        || manifest.integrity_sha256 != digest_hot_topic_manifest(manifest)?
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn sort_and_truncate_hits(hits: &mut Vec<RetrievalHit>, limit: u32) {
    hits.sort_by(|left, right| {
        left.explanation
            .rank_micros
            .cmp(&right.explanation.rank_micros)
            .then_with(|| {
                left.explanation
                    .scope_distance
                    .cmp(&right.explanation.scope_distance)
            })
            .then_with(|| authority_rank(left.authority).cmp(&authority_rank(right.authority)))
            .then_with(|| {
                right
                    .explanation
                    .observed_at_ms
                    .cmp(&left.explanation.observed_at_ms)
            })
            .then_with(|| left.explanation.domain.cmp(&right.explanation.domain))
            .then_with(|| left.stable_id.cmp(&right.stable_id))
    });
    hits.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
}

fn memory_hit(
    record: MemoryRecord,
    rank_micros: i64,
    query_scope: &ContextScope,
    query_applicability: &ClaimApplicability,
) -> RetrievalHit {
    let scope_distance = scope_distance(
        query_scope,
        query_applicability,
        &record.scope,
        &record.applicability,
    );
    RetrievalHit {
        stable_id: record.memory_id.to_string(),
        version: record.version,
        kind: record.kind,
        content: record.content,
        authority: record.authority,
        integrity_sha256: record.integrity_sha256,
        explanation: RetrievalExplanation {
            domain: RetrievalDomain::Memory,
            scope_kind: Some(record.scope_kind),
            matched_scope: record.scope,
            matched_applicability: record.applicability,
            sources: record.sources,
            derivation: record.derivation,
            rank_micros,
            scope_distance,
            observed_at_ms: record.observed_at_ms,
            valid_from_ms: record.valid_from_ms,
            valid_until_ms: record.valid_until_ms,
            advisory_only: true,
        },
    }
}

fn knowledge_hit(
    record: KnowledgeRecord,
    rank_micros: i64,
    query_scope: &ContextScope,
    query_applicability: &ClaimApplicability,
) -> RetrievalHit {
    let scope_distance = scope_distance(
        query_scope,
        query_applicability,
        &record.scope,
        &record.applicability,
    );
    RetrievalHit {
        stable_id: record.knowledge_id.to_string(),
        version: record.version,
        kind: record.kind,
        content: record.content,
        authority: record.authority,
        integrity_sha256: record.integrity_sha256,
        explanation: RetrievalExplanation {
            domain: RetrievalDomain::NewKnowledge,
            scope_kind: None,
            matched_scope: record.scope,
            matched_applicability: record.applicability,
            sources: record.sources,
            derivation: record.derivation,
            rank_micros,
            scope_distance,
            observed_at_ms: record.observed_at_ms,
            valid_from_ms: record.valid_from_ms,
            valid_until_ms: record.valid_until_ms,
            advisory_only: true,
        },
    }
}

fn indexed_candidate_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, i64, String)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn parse_fts_version(value: &str, name: &'static str) -> Result<u64, MemoryStoreError> {
    value
        .parse::<u64>()
        .map_err(|_| MemoryStoreError::InvalidStoredValue(name))
}

fn normalized_fts_query(text: &str) -> Result<String, MemoryStoreError> {
    let terms = text
        .split(|character: char| !(character.is_alphanumeric() || character == '_'))
        .filter(|term| !term.is_empty())
        .take(32)
        .map(|term| term.chars().take(64).collect::<String>())
        .map(|term| format!("\"{term}\""))
        .collect::<Vec<_>>();
    if terms.is_empty() {
        return Err(MemoryStoreError::EmptyRetrievalQuery);
    }
    Ok(terms.join(" OR "))
}

fn scoped_fts_query(query: &RetrievalQuery) -> Result<String, MemoryStoreError> {
    let content_query = normalized_fts_query(&query.text)?;
    let partitions = visible_fts_partitions(&query.scope, &query.applicability)?;
    if partitions.is_empty() {
        return Err(MemoryStoreError::InvalidInput("retrieval scope partition"));
    }
    let partition_query = partitions
        .into_iter()
        .map(|partition| format!("\"{partition}\""))
        .collect::<Vec<_>>()
        .join(" OR ");
    Ok(format!(
        "scope_partition : ({partition_query}) AND content : ({content_query})"
    ))
}

fn visible_fts_partitions(
    query_scope: &ContextScope,
    query_applicability: &ClaimApplicability,
) -> Result<Vec<String>, MemoryStoreError> {
    let mut scopes = vec![ContextScope {
        owner_id: query_scope.owner_id,
        profile_id: None,
        project_id: None,
        conversation_id: None,
    }];
    if let Some(profile_id) = query_scope.profile_id {
        scopes.push(ContextScope {
            owner_id: query_scope.owner_id,
            profile_id: Some(profile_id),
            project_id: None,
            conversation_id: None,
        });
    }
    if let (Some(profile_id), Some(project_id)) = (query_scope.profile_id, query_scope.project_id) {
        scopes.push(ContextScope {
            owner_id: query_scope.owner_id,
            profile_id: Some(profile_id),
            project_id: Some(project_id),
            conversation_id: None,
        });
    }
    if let (Some(profile_id), Some(conversation_id)) = (
        query_scope.profile_id, query_scope.conversation_id,
    ) {
        scopes.push(ContextScope {
            owner_id: query_scope.owner_id,
            profile_id: Some(profile_id),
            project_id: query_scope.project_id,
            conversation_id: Some(conversation_id),
        });
    }

    let mut partitions = BTreeSet::new();
    for scope in scopes {
        let branch_ids = if scope.project_id.is_some() || scope.conversation_id.is_some() {
            optional_query_values(query_applicability.branch_id)
        } else {
            vec![None]
        };
        let workspace_revisions = if scope.project_id.is_some() || scope.conversation_id.is_some() {
            optional_query_values(query_applicability.workspace_revision.clone())
        } else {
            vec![None]
        };
        let task_ids = if scope.conversation_id.is_some() {
            optional_query_values(query_applicability.task_id)
        } else {
            vec![None]
        };
        for task_id in &task_ids {
            for branch_id in &branch_ids {
                for workspace_revision in &workspace_revisions {
                    let applicability = ClaimApplicability {
                        task_id: *task_id,
                        branch_id: *branch_id,
                        workspace_revision: workspace_revision.clone(),
                    };
                    partitions.insert(fts_partition_token(&scope, &applicability)?);
                }
            }
        }
    }
    Ok(partitions.into_iter().collect())
}

fn optional_query_values<T: Clone>(value: Option<T>) -> Vec<Option<T>> {
    let mut values = vec![None];
    if let Some(value) = value {
        values.push(Some(value));
    }
    values
}

fn fts_partition_token(
    scope: &ContextScope,
    applicability: &ClaimApplicability,
) -> Result<String, MemoryStoreError> {
    Ok(format!(
        "s{}",
        digest_json(&("local-ai-fts-scope-partition-v1", scope, applicability))?
    ))
}

#[cfg(test)]
mod fts_scope_partition_tests {
    use super::{fts_partition_token, scoped_fts_query, visible_fts_partitions};
    use crate::{ClaimApplicability, ContextScope, RetrievalQuery};
    use local_ai_core::{BranchId, ConversationId, OwnerId, ProfileId, ProjectId, TaskId};

    #[test]
    fn full_task_query_enumerates_only_legal_ancestor_partitions() {
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(ConversationId::new()),
        };
        let applicability = ClaimApplicability {
            task_id: Some(TaskId::new()),
            branch_id: Some(BranchId::new()),
            workspace_revision: Some("revision-seven".into()),
        };

        let partitions =
            visible_fts_partitions(&scope, &applicability).expect("visible partitions");

        assert_eq!(partitions.len(), 14);
        assert!(partitions.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(partitions.iter().all(|partition| {
            partition.len() == 65
                && partition.starts_with('s')
                && partition[1..]
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())
        }));
        assert!(
            partitions
                .contains(&fts_partition_token(&scope, &applicability).expect("exact partition"))
        );

        let mut foreign_scope = scope.clone();
        foreign_scope.project_id = Some(ProjectId::new());
        assert!(!partitions.contains(
            &fts_partition_token(&foreign_scope, &applicability).expect("foreign partition")
        ));
    }

    #[test]
    fn model_query_contains_only_bounded_partition_tokens_and_content_terms() {
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: None,
        };
        let applicability = ClaimApplicability {
            task_id: None,
            branch_id: Some(BranchId::new()),
            workspace_revision: Some("private-revision-label".into()),
        };
        let query = RetrievalQuery {
            scope,
            applicability,
            text: "Which fixture passed?".into(),
            limit: 10,
            applicable_at_ms: 1,
            include_memory: true,
            include_new_knowledge: true,
        };

        let compiled = scoped_fts_query(&query).expect("compiled query");

        assert_eq!(compiled.matches(" OR ").count(), 7);
        assert!(compiled.len() < 1024);
        assert!(compiled.contains("content : (\"Which\" OR \"fixture\" OR \"passed\")"));
        assert!(!compiled.contains(&query.scope.owner_id.to_string()));
        assert!(!compiled.contains("private-revision-label"));
    }
}

fn scope_allows_memory(
    query_scope: &ContextScope,
    query_applicability: &ClaimApplicability,
    record: &MemoryRecord,
) -> bool {
    if !scope_allows(query_scope, &record.scope)
        || !applicability_allows(query_applicability, &record.applicability)
    {
        return false;
    }
    match record.scope_kind {
        MemoryScope::OwnerGlobal => true,
        MemoryScope::Profile => record.scope.profile_id == query_scope.profile_id,
        MemoryScope::Project => {
            record.scope.profile_id == query_scope.profile_id
                && record.scope.project_id == query_scope.project_id
        }
        MemoryScope::Conversation => record.scope == *query_scope,
        MemoryScope::Task => {
            record.scope == *query_scope
                && record.applicability.task_id == query_applicability.task_id
        }
    }
}

fn applicability_allows(query: &ClaimApplicability, record: &ClaimApplicability) -> bool {
    record
        .task_id
        .is_none_or(|value| Some(value) == query.task_id)
        && record
            .branch_id
            .is_none_or(|value| Some(value) == query.branch_id)
        && record
            .workspace_revision
            .as_ref()
            .is_none_or(|value| Some(value) == query.workspace_revision.as_ref())
}

fn scope_allows(query: &ContextScope, record: &ContextScope) -> bool {
    // A private General conversation has an exact absent project, not a
    // wildcard that can be promoted into a project-scoped private query.
    (record.conversation_id.is_none() || record.project_id == query.project_id)
        && query.owner_id == record.owner_id
        && record
            .profile_id
            .is_none_or(|value| Some(value) == query.profile_id)
        && record
            .project_id
            .is_none_or(|value| Some(value) == query.project_id)
        && record
            .conversation_id
            .is_none_or(|value| Some(value) == query.conversation_id)
}

fn scope_distance(
    query_scope: &ContextScope,
    query_applicability: &ClaimApplicability,
    record_scope: &ContextScope,
    record_applicability: &ClaimApplicability,
) -> u8 {
    scope_depth(query_scope, query_applicability)
        .saturating_sub(scope_depth(record_scope, record_applicability))
}

fn scope_depth(scope: &ContextScope, applicability: &ClaimApplicability) -> u8 {
    1_u8.saturating_add(u8::from(scope.profile_id.is_some()))
        .saturating_add(u8::from(scope.project_id.is_some()))
        .saturating_add(u8::from(scope.conversation_id.is_some()))
        .saturating_add(u8::from(applicability.task_id.is_some()))
}

const fn authority_rank(authority: MemoryAuthority) -> u8 {
    match authority {
        MemoryAuthority::OwnerCorrection => 0,
        MemoryAuthority::OwnerExplicit => 1,
        MemoryAuthority::ControllerObserved => 2,
        MemoryAuthority::ModelProposal => 3,
        MemoryAuthority::ExternalUntrusted => 4,
    }
}

fn validate_control_scope(
    owner_id: OwnerId,
    profile_id: Option<ProfileId>,
) -> Result<(), MemoryStoreError> {
    if !owner_id.is_v7() || profile_id.is_some_and(|value| !value.is_v7()) {
        return Err(MemoryStoreError::InvalidInput("memory controls scope"));
    }
    Ok(())
}

fn validate_controls_update(update: &MemoryControlsUpdate) -> Result<(), MemoryStoreError> {
    validate_control_scope(update.owner_id, update.profile_id)?;
    if update.expected_version == 0 || !update.event_id.is_v7() || update.occurred_at_ms < 0 {
        return Err(MemoryStoreError::InvalidInput("memory controls update"));
    }
    Ok(())
}

pub(crate) fn record_external_context_exposure_in_transaction(
    transaction: &Transaction<'_>,
    create: &ExternalContextExposureCreate,
) -> Result<ExternalContextExposure, MemoryStoreError> {
    validate_external_context_exposure_create(create)?;
    if let Some(existing) = load_external_context_exposure(transaction, create.exposure_id)? {
        if external_context_exposure_matches_create(&existing, create) {
            return Ok(existing);
        }
        return Err(MemoryStoreError::StaleRevision);
    }

    let conversation = load_conversation_record(transaction, create.conversation_id)?;
    if conversation.scope.owner_id != create.authorizing_owner_id {
        return Err(MemoryStoreError::NotFound);
    }
    let branch = load_branch_record(transaction, create.branch_id)?;
    if branch.conversation_id != create.conversation_id
        || create.observed_at_ms < branch.created_at_ms
    {
        return Err(MemoryStoreError::InvalidInput(
            "external context exposure scope",
        ));
    }
    let prior_curation_event_seq = transaction.query_row(
        "SELECT COALESCE(MAX(event_seq), 0) FROM curation_events
         WHERE conversation_id = ?1",
        [create.conversation_id.to_string()],
        |row| row.get::<_, i64>(0),
    )?;

    let mut record = ExternalContextExposure {
        exposure_id: create.exposure_id,
        authorizing_owner_id: create.authorizing_owner_id,
        conversation_id: create.conversation_id,
        branch_id: create.branch_id,
        context_kind: create.context_kind,
        source_id: create.source_id.clone(),
        source_sha256: create.source_sha256,
        observed_at_ms: create.observed_at_ms,
        recorded_at_ms: create.recorded_at_ms,
        prior_curation_event_seq: i64_to_u64(prior_curation_event_seq, "prior curation event seq")?,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_external_context_exposure(&record)?;
    insert_external_context_exposure(transaction, &record)?;
    cancel_exposed_conversation_curation(transaction, &record)?;
    Ok(record)
}

pub(crate) fn verify_external_context_exposure(
    connection: &Connection,
    create: &ExternalContextExposureCreate,
) -> Result<(), MemoryStoreError> {
    validate_external_context_exposure_create(create)?;
    let retained = load_external_context_exposure(connection, create.exposure_id)?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if !external_context_exposure_matches_create(&retained, create) {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn validate_external_context_exposure_create(
    create: &ExternalContextExposureCreate,
) -> Result<(), MemoryStoreError> {
    if !create.exposure_id.is_v7()
        || !create.authorizing_owner_id.is_v7()
        || !create.conversation_id.is_v7()
        || !create.branch_id.is_v7()
        || !valid_text(&create.source_id, 4096)
        || create.observed_at_ms < 0
        || create.recorded_at_ms < create.observed_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("external context exposure"));
    }
    reject_secret(&create.source_id)
}

fn validate_curation_request(
    lease_id: CurationLeaseId,
    event_id: EventId,
    now_ms: i64,
    policy: CurationPolicy,
) -> Result<(), MemoryStoreError> {
    if !lease_id.is_v7() || !event_id.is_v7() || now_ms < 0 {
        return Err(MemoryStoreError::InvalidInput("curation policy"));
    }
    validate_curation_policy(policy)
}

fn validate_curation_policy(policy: CurationPolicy) -> Result<(), MemoryStoreError> {
    if policy.minimum_owner_messages == 0
        || policy.maximum_messages_per_batch == 0
        || policy.maximum_messages_per_batch > MAX_CURATION_BATCH_MESSAGES
        || policy.minimum_owner_messages > policy.maximum_messages_per_batch
        || policy.idle_interval_ms == 0
        || policy.lease_duration_ms == 0
        || policy.candidate_ttl_ms == 0
        || policy.idle_interval_ms > MAX_CURATION_INTERVAL_MS
        || policy.lease_duration_ms > MAX_CURATION_INTERVAL_MS
        || policy.candidate_ttl_ms > MAX_CURATION_INTERVAL_MS
    {
        return Err(MemoryStoreError::InvalidInput("curation policy"));
    }
    Ok(())
}

fn memory_control_key(
    owner_id: OwnerId,
    profile_id: Option<ProfileId>,
) -> Result<String, MemoryStoreError> {
    validate_control_scope(owner_id, profile_id)?;
    Ok(digest_json(&("memory-controls-v1", owner_id, profile_id))?.to_hex())
}

fn digest_memory_controls(record: &MemoryControls) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        record.owner_id,
        record.profile_id,
        record.version,
        record.recall_enabled,
        record.proposals_enabled,
        record.updated_at_ms,
    ))
}

fn ensure_memory_controls(
    transaction: &Transaction<'_>,
    owner_id: OwnerId,
    profile_id: Option<ProfileId>,
    created_at_ms: i64,
) -> Result<MemoryControls, MemoryStoreError> {
    ensure_storage_quota(transaction, owner_id, created_at_ms)?;
    match load_memory_controls(transaction, owner_id, profile_id) {
        Ok(record) => return Ok(record),
        Err(MemoryStoreError::NotFound) => {}
        Err(error) => return Err(error),
    }
    let mut record = MemoryControls {
        owner_id,
        profile_id,
        version: 1,
        recall_enabled: true,
        proposals_enabled: true,
        updated_at_ms: created_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_memory_controls(&record)?;
    let record_json = checked_json(&record)?;
    let key = memory_control_key(owner_id, profile_id)?;
    transaction.execute(
        "INSERT INTO memory_controls(
            control_key, owner_id, profile_id, version, recall_enabled,
            proposals_enabled, updated_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            key,
            owner_id.to_string(),
            profile_id.map(|value| value.to_string()),
            u64_to_i64(record.version)?,
            bool_to_i64(record.recall_enabled),
            bool_to_i64(record.proposals_enabled),
            record.updated_at_ms,
            record_json,
            record.integrity_sha256.as_bytes().as_slice()
        ],
    )?;
    append_memory_control_event(
        transaction,
        EventId::new(),
        &record,
        "created",
        created_at_ms,
    )?;
    Ok(record)
}

fn load_memory_controls(
    connection: &Connection,
    owner_id: OwnerId,
    profile_id: Option<ProfileId>,
) -> Result<MemoryControls, MemoryStoreError> {
    let key = memory_control_key(owner_id, profile_id)?;
    let stored: (String, Option<String>, i64, i64, i64, i64, String, Vec<u8>) = connection
        .query_row(
            "SELECT owner_id, profile_id, version, recall_enabled,
                    proposals_enabled, updated_at_ms, record_json, integrity_sha256
             FROM memory_controls WHERE control_key = ?1",
            [key],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: MemoryControls = serde_json::from_str(&stored.6)?;
    let digest = decode_digest(&stored.7)?;
    if stored.0 != record.owner_id.to_string()
        || stored.1 != record.profile_id.map(|value| value.to_string())
        || stored.2 != u64_to_i64(record.version)?
        || stored.3 != bool_to_i64(record.recall_enabled)
        || stored.4 != bool_to_i64(record.proposals_enabled)
        || stored.5 != record.updated_at_ms
        || record.owner_id != owner_id
        || record.profile_id != profile_id
        || record.version == 0
        || record.updated_at_ms < 0
        || record.integrity_sha256 != digest
        || digest_memory_controls(&record)? != digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn memory_recall_enabled(
    connection: &Connection,
    owner_id: OwnerId,
    profile_id: Option<ProfileId>,
) -> Result<bool, MemoryStoreError> {
    match load_memory_controls(connection, owner_id, profile_id) {
        Ok(controls) => Ok(controls.recall_enabled),
        Err(MemoryStoreError::NotFound) if profile_id.is_some() => {
            match load_memory_controls(connection, owner_id, None) {
                Ok(controls) => Ok(controls.recall_enabled),
                Err(MemoryStoreError::NotFound) => Ok(false),
                Err(error) => Err(error),
            }
        }
        Err(MemoryStoreError::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

fn append_memory_control_event(
    transaction: &Transaction<'_>,
    event_id: EventId,
    record: &MemoryControls,
    event_kind: &'static str,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let payload_json = checked_json(record)?;
    transaction.execute(
        "INSERT INTO memory_control_events(
            event_id, control_key, version, event_kind, occurred_at_ms, payload_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            event_id.to_string(),
            memory_control_key(record.owner_id, record.profile_id)?,
            u64_to_i64(record.version)?,
            event_kind,
            occurred_at_ms,
            payload_json
        ],
    )?;
    Ok(())
}

fn insert_external_context_exposure(
    transaction: &Transaction<'_>,
    record: &ExternalContextExposure,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO external_context_exposures(
            exposure_id, owner_id, conversation_id, branch_id, context_kind,
            source_id, source_sha256, observed_at_ms, recorded_at_ms,
            prior_curation_event_seq, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            record.exposure_id.to_string(),
            record.authorizing_owner_id.to_string(),
            record.conversation_id.to_string(),
            record.branch_id.to_string(),
            encode_external_context_kind(record.context_kind),
            record.source_id,
            record.source_sha256.as_bytes().as_slice(),
            record.observed_at_ms,
            record.recorded_at_ms,
            u64_to_i64(record.prior_curation_event_seq)?,
            checked_json(record)?,
            record.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_external_context_exposure(
    connection: &Connection,
    exposure_id: EventId,
) -> Result<Option<ExternalContextExposure>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT owner_id, conversation_id, branch_id, context_kind,
                    source_id, source_sha256, observed_at_ms, recorded_at_ms,
                    prior_curation_event_seq, record_json, integrity_sha256
             FROM external_context_exposures WHERE exposure_id = ?1",
            [exposure_id.to_string()],
            |row| {
                Ok(StoredExternalContextExposureProjection {
                    owner_id: row.get(0)?,
                    conversation_id: row.get(1)?,
                    branch_id: row.get(2)?,
                    context_kind: row.get(3)?,
                    source_id: row.get(4)?,
                    source_sha256: row.get(5)?,
                    observed_at_ms: row.get(6)?,
                    recorded_at_ms: row.get(7)?,
                    prior_curation_event_seq: row.get(8)?,
                    record_json: row.get(9)?,
                    integrity_sha256: row.get(10)?,
                })
            },
        )
        .optional()?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    let record: ExternalContextExposure = serde_json::from_str(&stored.record_json)?;
    let stored_digest = decode_digest(&stored.integrity_sha256)?;
    let conversation = load_conversation_record(connection, record.conversation_id)?;
    let branch = load_branch_record(connection, record.branch_id)?;
    reject_secret(&record.source_id)?;
    if record.exposure_id != exposure_id
        || stored.owner_id != record.authorizing_owner_id.to_string()
        || stored.conversation_id != record.conversation_id.to_string()
        || stored.branch_id != record.branch_id.to_string()
        || decode_external_context_kind(&stored.context_kind)? != record.context_kind
        || stored.source_id != record.source_id
        || decode_digest(&stored.source_sha256)? != record.source_sha256
        || stored.observed_at_ms != record.observed_at_ms
        || stored.recorded_at_ms != record.recorded_at_ms
        || i64_to_u64(stored.prior_curation_event_seq, "prior curation event seq")?
            != record.prior_curation_event_seq
        || record.integrity_sha256 != stored_digest
        || digest_external_context_exposure(&record)? != stored_digest
        || conversation.scope.owner_id != record.authorizing_owner_id
        || branch.conversation_id != record.conversation_id
        || record.observed_at_ms < branch.created_at_ms
        || record.recorded_at_ms < record.observed_at_ms
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(Some(record))
}

fn external_context_exposure_matches_create(
    record: &ExternalContextExposure,
    create: &ExternalContextExposureCreate,
) -> bool {
    record.exposure_id == create.exposure_id
        && record.authorizing_owner_id == create.authorizing_owner_id
        && record.conversation_id == create.conversation_id
        && record.branch_id == create.branch_id
        && record.context_kind == create.context_kind
        && record.source_id == create.source_id
        && record.source_sha256 == create.source_sha256
        && record.observed_at_ms == create.observed_at_ms
        && record.recorded_at_ms == create.recorded_at_ms
}

fn validate_turn_attachment_draft(
    draft: &TurnAttachmentDraft,
    payload: &[u8],
) -> Result<TurnAttachmentContentMode, MemoryStoreError> {
    if !draft.attachment_id.is_v7()
        || !draft.exposure_id.is_v7()
        || !draft.authorizing_owner_id.is_v7()
        || !draft.conversation_id.is_v7()
        || !draft.branch_id.is_v7()
        || !draft.message_id.is_v7()
        || !valid_text(&draft.original_name, 255)
        || !valid_text(&draft.relative_path, 4096)
        || !valid_text(&draft.media_type, 256)
        || draft.observed_at_ms < 0
        || draft.recorded_at_ms < draft.observed_at_ms
        || draft.declared_bytes > MAX_TURN_ATTACHMENT_BYTES
        || u64::try_from(payload.len()).ok() != Some(draft.declared_bytes)
        || !normalized_attachment_name(&draft.original_name)
        || !normalized_attachment_path(&draft.relative_path)
        || draft.relative_path.rsplit('/').next() != Some(draft.original_name.as_str())
        || !normalized_media_type(&draft.media_type)
    {
        return Err(MemoryStoreError::InvalidInput("turn attachment"));
    }
    for metadata in [
        draft.original_name.as_str(),
        draft.relative_path.as_str(),
        draft.media_type.as_str(),
    ] {
        reject_secret(metadata)?;
    }
    if attachment_is_model_visible_text(&draft.media_type, &draft.original_name) {
        let text = std::str::from_utf8(payload)
            .map_err(|_| MemoryStoreError::InvalidInput("turn attachment UTF-8"))?;
        reject_secret(text)?;
        Ok(TurnAttachmentContentMode::UntrustedUtf8)
    } else {
        Ok(TurnAttachmentContentMode::MetadataOnly)
    }
}

fn validate_turn_attachment_scope(
    connection: &Connection,
    draft: &TurnAttachmentDraft,
) -> Result<(), MemoryStoreError> {
    let conversation = load_conversation_record(connection, draft.conversation_id)?;
    let branch = load_branch_record(connection, draft.branch_id)?;
    let message = load_message(connection, draft.message_id)?;
    if conversation.scope.owner_id != draft.authorizing_owner_id {
        return Err(MemoryStoreError::NotFound);
    }
    if branch.conversation_id != draft.conversation_id
        || message.conversation_id != draft.conversation_id
        || message.branch_id != draft.branch_id
        || message.role != MessageRole::Owner
        || draft.observed_at_ms < message.occurred_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("turn attachment scope"));
    }
    Ok(())
}

fn normalized_attachment_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && name.trim() == name
}

fn normalized_attachment_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains(['\\', '\0'])
        && path
            .split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..")
}

fn normalized_media_type(media_type: &str) -> bool {
    media_type == media_type.to_ascii_lowercase()
        && media_type.split_once('/').is_some_and(|(kind, subtype)| {
            !kind.is_empty()
                && !subtype.is_empty()
                && kind
                    .bytes()
                    .chain(subtype.bytes())
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-'))
        })
}

fn attachment_is_model_visible_text(media_type: &str, original_name: &str) -> bool {
    media_type.starts_with("text/")
        || matches!(
            media_type,
            "application/json"
                | "application/ld+json"
                | "application/xml"
                | "application/yaml"
                | "application/toml"
                | "application/javascript"
                | "application/x-httpd-php"
                | "application/x-sh"
                | "application/x-yaml"
        )
        || (media_type == "application/octet-stream"
            && matches!(
                original_name,
                "Dockerfile" | "Makefile" | "Rakefile" | "Gemfile" | "Justfile"
            ))
}

fn digest_turn_attachment(
    manifest: &TurnAttachmentManifest,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "turn-attachment-v1",
        manifest.attachment_id,
        manifest.exposure_id,
        manifest.authorizing_owner_id,
        manifest.conversation_id,
        manifest.branch_id,
        manifest.message_id,
        &manifest.original_name,
        &manifest.relative_path,
        &manifest.media_type,
        manifest.content_mode,
        manifest.object_sha256,
        manifest.object_bytes,
        manifest.observed_at_ms,
        manifest.recorded_at_ms,
        manifest.grants_capability,
    ))
}

fn insert_turn_attachment(
    transaction: &Transaction<'_>,
    manifest: &TurnAttachmentManifest,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO turn_attachments(
            attachment_id, exposure_id, owner_id, conversation_id, branch_id,
            message_id, original_name, relative_path, media_type, content_mode,
            object_sha256, object_bytes, observed_at_ms, recorded_at_ms,
            grants_capability, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                   ?13, ?14, ?15, ?16, ?17)",
        params![
            manifest.attachment_id.to_string(),
            manifest.exposure_id.to_string(),
            manifest.authorizing_owner_id.to_string(),
            manifest.conversation_id.to_string(),
            manifest.branch_id.to_string(),
            manifest.message_id.to_string(),
            manifest.original_name,
            manifest.relative_path,
            manifest.media_type,
            encode_turn_attachment_content_mode(manifest.content_mode),
            manifest.object_sha256.as_bytes().as_slice(),
            u64_to_i64(manifest.object_bytes)?,
            manifest.observed_at_ms,
            manifest.recorded_at_ms,
            bool_to_i64(manifest.grants_capability),
            checked_json(manifest)?,
            manifest.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_turn_attachment(
    connection: &Connection,
    attachment_id: AttachmentId,
) -> Result<Option<TurnAttachmentManifest>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT exposure_id, owner_id, conversation_id, branch_id, message_id,
                    original_name, relative_path, media_type, content_mode,
                    object_sha256, object_bytes, observed_at_ms, recorded_at_ms,
                    grants_capability, record_json, integrity_sha256
             FROM turn_attachments WHERE attachment_id = ?1",
            [attachment_id.to_string()],
            |row| {
                Ok(StoredTurnAttachmentProjection {
                    exposure_id: row.get(0)?,
                    owner_id: row.get(1)?,
                    conversation_id: row.get(2)?,
                    branch_id: row.get(3)?,
                    message_id: row.get(4)?,
                    original_name: row.get(5)?,
                    relative_path: row.get(6)?,
                    media_type: row.get(7)?,
                    content_mode: row.get(8)?,
                    object_sha256: row.get(9)?,
                    object_bytes: row.get(10)?,
                    observed_at_ms: row.get(11)?,
                    recorded_at_ms: row.get(12)?,
                    grants_capability: row.get(13)?,
                    record_json: row.get(14)?,
                    integrity_sha256: row.get(15)?,
                })
            },
        )
        .optional()?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    let manifest: TurnAttachmentManifest = serde_json::from_str(&stored.record_json)?;
    let stored_integrity = decode_digest(&stored.integrity_sha256)?;
    let stored_object_sha256 = decode_digest(&stored.object_sha256)?;
    let object_bytes = i64_to_u64(stored.object_bytes, "turn attachment bytes")?;
    let conversation = load_conversation_record(connection, manifest.conversation_id)?;
    let branch = load_branch_record(connection, manifest.branch_id)?;
    let message = load_message(connection, manifest.message_id)?;
    let exposure = load_external_context_exposure(connection, manifest.exposure_id)?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if manifest.attachment_id != attachment_id
        || stored.exposure_id != manifest.exposure_id.to_string()
        || stored.owner_id != manifest.authorizing_owner_id.to_string()
        || stored.conversation_id != manifest.conversation_id.to_string()
        || stored.branch_id != manifest.branch_id.to_string()
        || stored.message_id != manifest.message_id.to_string()
        || stored.original_name != manifest.original_name
        || stored.relative_path != manifest.relative_path
        || stored.media_type != manifest.media_type
        || decode_turn_attachment_content_mode(&stored.content_mode)? != manifest.content_mode
        || stored_object_sha256 != manifest.object_sha256
        || object_bytes != manifest.object_bytes
        || stored.observed_at_ms != manifest.observed_at_ms
        || stored.recorded_at_ms != manifest.recorded_at_ms
        || stored.grants_capability != bool_to_i64(manifest.grants_capability)
        || manifest.grants_capability
        || manifest.object_bytes > MAX_TURN_ATTACHMENT_BYTES
        || manifest.integrity_sha256 != stored_integrity
        || digest_turn_attachment(&manifest)? != stored_integrity
        || conversation.scope.owner_id != manifest.authorizing_owner_id
        || branch.conversation_id != manifest.conversation_id
        || message.conversation_id != manifest.conversation_id
        || message.branch_id != manifest.branch_id
        || message.role != MessageRole::Owner
        || manifest.observed_at_ms < message.occurred_at_ms
        || exposure.authorizing_owner_id != manifest.authorizing_owner_id
        || exposure.conversation_id != manifest.conversation_id
        || exposure.branch_id != manifest.branch_id
        || exposure.context_kind != ExternalContextKind::Attachment
        || exposure.source_sha256 != manifest.object_sha256
        || exposure.observed_at_ms != manifest.observed_at_ms
        || exposure.recorded_at_ms != manifest.recorded_at_ms
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for metadata in [
        manifest.original_name.as_str(),
        manifest.relative_path.as_str(),
        manifest.media_type.as_str(),
    ] {
        reject_secret(metadata)?;
    }
    Ok(Some(manifest))
}

fn turn_attachment_matches_draft(
    manifest: &TurnAttachmentManifest,
    draft: &TurnAttachmentDraft,
    content_mode: TurnAttachmentContentMode,
    payload_sha256: Sha256Digest,
) -> bool {
    manifest.attachment_id == draft.attachment_id
        && manifest.exposure_id == draft.exposure_id
        && manifest.authorizing_owner_id == draft.authorizing_owner_id
        && manifest.conversation_id == draft.conversation_id
        && manifest.branch_id == draft.branch_id
        && manifest.message_id == draft.message_id
        && manifest.original_name == draft.original_name
        && manifest.relative_path == draft.relative_path
        && manifest.media_type == draft.media_type
        && manifest.content_mode == content_mode
        && manifest.object_sha256 == payload_sha256
        && manifest.object_bytes == draft.declared_bytes
        && manifest.observed_at_ms == draft.observed_at_ms
        && manifest.recorded_at_ms == draft.recorded_at_ms
        && !manifest.grants_capability
}

fn verify_turn_attachment_evidence(
    evidence: &EvidenceStore,
    manifest: &TurnAttachmentManifest,
) -> Result<(), MemoryStoreError> {
    let receipt = evidence.verify(manifest.object_sha256)?;
    if receipt.bytes != manifest.object_bytes {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

const fn encode_turn_attachment_content_mode(value: TurnAttachmentContentMode) -> &'static str {
    match value {
        TurnAttachmentContentMode::UntrustedUtf8 => "untrusted_utf8",
        TurnAttachmentContentMode::MetadataOnly => "metadata_only",
    }
}

fn decode_turn_attachment_content_mode(
    value: &str,
) -> Result<TurnAttachmentContentMode, MemoryStoreError> {
    match value {
        "untrusted_utf8" => Ok(TurnAttachmentContentMode::UntrustedUtf8),
        "metadata_only" => Ok(TurnAttachmentContentMode::MetadataOnly),
        _ => Err(MemoryStoreError::InvalidStoredValue(
            "turn attachment content mode",
        )),
    }
}

fn cancel_exposed_conversation_curation(
    transaction: &Transaction<'_>,
    exposure: &ExternalContextExposure,
) -> Result<(), MemoryStoreError> {
    let active_lease_id = transaction
        .query_row(
            "SELECT lease_id FROM curation_states
             WHERE conversation_id = ?1 AND lease_id IS NOT NULL",
            [exposure.conversation_id.to_string()],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let Some(active_lease_id) = active_lease_id else {
        return Ok(());
    };
    let lease_id = parse_curation_lease_id(&active_lease_id)?;
    let lease = load_active_curation_lease(transaction, lease_id)?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if exposure.recorded_at_ms < lease.claimed_at_ms {
        return Err(MemoryStoreError::InvalidInput(
            "external context exposure time",
        ));
    }
    let event_kind = if exposure.recorded_at_ms >= lease.expires_at_ms {
        "expired"
    } else {
        "released"
    };
    append_curation_event(
        transaction,
        EventId::new(),
        &lease,
        event_kind,
        exposure.recorded_at_ms,
    )?;
    clear_curation_lease(transaction, &lease)
}

fn eligible_curation_candidates(
    transaction: &Transaction<'_>,
    idle_before_ms: i64,
    minimum_owner_messages: u32,
    conversation_id: Option<ConversationId>,
    source_selection: CurationSourceSelection,
) -> Result<Vec<CurationCandidate>, MemoryStoreError> {
    let mut statement = transaction.prepare(
        "SELECT c.conversation_id, c.record_json, cs.watermark_seq,
                cs.latest_seq, cs.last_activity_at_ms
         FROM curation_states cs
         JOIN conversations c ON c.conversation_id = cs.conversation_id
         WHERE cs.lease_id IS NULL AND c.temporary = 0
           AND c.contribution_enabled = 1
           AND (?3 IS NULL OR c.conversation_id = ?3)
           AND NOT EXISTS (
               SELECT 1 FROM external_context_exposures exposure
               WHERE exposure.conversation_id = c.conversation_id
           )
           AND CASE WHEN ?4 = 0 THEN cs.last_activity_at_ms ELSE (
               SELECT MAX(m.occurred_at_ms) FROM messages m
               WHERE m.conversation_id = c.conversation_id AND m.role = 'owner'
           ) END <= ?1
           AND (
               SELECT COUNT(*) FROM messages m
               WHERE m.conversation_id = c.conversation_id
                 AND m.seq > cs.watermark_seq AND m.role = 'owner'
           ) >= ?2
         ORDER BY cs.last_activity_at_ms, c.conversation_id
         LIMIT 128",
    )?;
    let stored = statement
        .query_map(
            params![
                idle_before_ms,
                i64::from(minimum_owner_messages),
                conversation_id.map(|id| id.to_string()),
                bool_to_i64(!source_selection.is_all_messages())
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let mut candidates = Vec::with_capacity(stored.len());
    for (conversation_text, record_json, watermark_seq, latest_seq, last_activity_at_ms) in stored {
        let conversation_id = parse_conversation_id(&conversation_text)?;
        let conversation: ConversationRecord = serde_json::from_str(&record_json)?;
        if conversation.conversation_id != conversation_id {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        ensure_conversation_scope(transaction, conversation_id, &conversation.scope)?;
        candidates.push(CurationCandidate {
            conversation_id,
            conversation,
            watermark_seq,
            latest_seq,
            last_activity_at_ms,
        });
    }
    Ok(candidates)
}

fn try_claim_curation_candidate(
    transaction: &Transaction<'_>,
    candidate: &CurationCandidate,
    lease_id: CurationLeaseId,
    event_id: EventId,
    now_ms: i64,
    policy: CurationPolicy,
    source_selection: CurationSourceSelection,
) -> Result<Option<CurationLease>, MemoryStoreError> {
    let controls = load_memory_controls(
        transaction,
        candidate.conversation.scope.owner_id,
        candidate.conversation.scope.profile_id,
    )?;
    if !controls.proposals_enabled {
        return Ok(None);
    }
    let messages = load_curation_messages(
        transaction,
        candidate.conversation_id,
        candidate.watermark_seq,
        i64::from(policy.maximum_messages_per_batch),
        source_selection,
    )?;
    let minimum_owner_messages = usize::try_from(policy.minimum_owner_messages)
        .map_err(|_| MemoryStoreError::InvalidInput("curation policy"))?;
    if messages
        .iter()
        .filter(|message| message.role == MessageRole::Owner)
        .count()
        < minimum_owner_messages
    {
        return Ok(None);
    }
    let through_seq = messages
        .last()
        .map(|message| message.seq)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let lease_duration_ms = i64::try_from(policy.lease_duration_ms)
        .map_err(|_| MemoryStoreError::InvalidInput("curation policy"))?;
    let expires_at_ms = now_ms
        .checked_add(lease_duration_ms)
        .ok_or(MemoryStoreError::InvalidInput("curation lease time"))?;
    let changed = transaction.execute(
        "UPDATE curation_states
         SET lease_id = ?1, lease_claimed_at_ms = ?2,
             lease_expires_at_ms = ?3, lease_through_seq = ?4
         WHERE conversation_id = ?5 AND lease_id IS NULL
           AND watermark_seq = ?6 AND latest_seq = ?7
           AND last_activity_at_ms = ?8
           AND NOT EXISTS (
               SELECT 1 FROM external_context_exposures exposure
               WHERE exposure.conversation_id = curation_states.conversation_id
           )",
        params![
            lease_id.to_string(),
            now_ms,
            expires_at_ms,
            u64_to_i64(through_seq)?,
            candidate.conversation_id.to_string(),
            candidate.watermark_seq,
            candidate.latest_seq,
            candidate.last_activity_at_ms
        ],
    )?;
    if changed != 1 {
        return Ok(None);
    }
    let lease = CurationLease {
        lease_id,
        conversation_id: candidate.conversation_id,
        scope: candidate.conversation.scope.clone(),
        after_seq: i64_to_u64(candidate.watermark_seq, "curation watermark")?,
        through_seq,
        source_selection,
        claimed_at_ms: now_ms,
        expires_at_ms,
        messages,
    };
    append_curation_event(transaction, event_id, &lease, "claimed", now_ms)?;
    Ok(Some(lease))
}

fn load_curation_messages(
    connection: &Connection,
    conversation_id: ConversationId,
    after_seq: i64,
    limit: i64,
    source_selection: CurationSourceSelection,
) -> Result<Vec<MessageRecord>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT seq, message_id, conversation_id, branch_id, role, content,
                occurred_at_ms, parent_message_id, retry_of_message_id,
                edit_of_message_id, integrity_sha256
         FROM messages
         WHERE conversation_id = ?1 AND seq > ?2
           AND (?4 = 0 OR role = 'owner')
         ORDER BY seq LIMIT ?3",
    )?;
    let records = statement
        .query_map(
            params![
                conversation_id.to_string(),
                after_seq,
                limit,
                bool_to_i64(!source_selection.is_all_messages())
            ],
            message_from_row,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    for record in &records {
        verify_message(record)?;
    }
    Ok(records)
}

fn load_curation_message_range(
    connection: &Connection,
    conversation_id: ConversationId,
    after_seq: i64,
    through_seq: i64,
    source_selection: CurationSourceSelection,
) -> Result<Vec<MessageRecord>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT seq, message_id, conversation_id, branch_id, role, content,
                occurred_at_ms, parent_message_id, retry_of_message_id,
                edit_of_message_id, integrity_sha256
         FROM messages
         WHERE conversation_id = ?1 AND seq > ?2 AND seq <= ?3
           AND (?4 = 0 OR role = 'owner')
         ORDER BY seq",
    )?;
    let records = statement
        .query_map(
            params![
                conversation_id.to_string(),
                after_seq,
                through_seq,
                bool_to_i64(!source_selection.is_all_messages())
            ],
            message_from_row,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    for record in &records {
        verify_message(record)?;
    }
    let expected_through = i64_to_u64(through_seq, "curation through")?;
    if records.is_empty() || records.last().map(|record| record.seq) != Some(expected_through) {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(records)
}

fn load_active_curation_lease(
    connection: &Connection,
    lease_id: CurationLeaseId,
) -> Result<Option<CurationLease>, MemoryStoreError> {
    let stored: Option<(String, String, i64, i64, i64, i64)> = connection
        .query_row(
            "SELECT c.conversation_id, c.record_json, cs.watermark_seq,
                    cs.lease_through_seq, cs.lease_claimed_at_ms,
                    cs.lease_expires_at_ms
             FROM curation_states cs
             JOIN conversations c ON c.conversation_id = cs.conversation_id
             WHERE cs.lease_id = ?1",
            [lease_id.to_string()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((
        conversation_text,
        record_json,
        after_seq,
        through_seq,
        claimed_at_ms,
        expires_at_ms,
    )) = stored
    else {
        return Ok(None);
    };
    let conversation_id = parse_conversation_id(&conversation_text)?;
    let conversation: ConversationRecord = serde_json::from_str(&record_json)?;
    if conversation.conversation_id != conversation_id
        || claimed_at_ms < 0
        || expires_at_ms <= claimed_at_ms
        || through_seq <= after_seq
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    ensure_conversation_scope(connection, conversation_id, &conversation.scope)?;
    let payload = curation_recovery::claimed_payload(connection, lease_id)?;
    let messages = load_curation_message_range(
        connection,
        conversation_id,
        after_seq,
        through_seq,
        payload.source_selection,
    )?;
    let lease = CurationLease {
        lease_id,
        conversation_id,
        scope: conversation.scope,
        after_seq: i64_to_u64(after_seq, "curation watermark")?,
        through_seq: i64_to_u64(through_seq, "curation through")?,
        source_selection: payload.source_selection,
        claimed_at_ms,
        expires_at_ms,
        messages,
    };
    if curation_event_payload(&lease) != payload {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(Some(lease))
}

fn curation_event_matches(
    connection: &Connection,
    event_id: EventId,
    lease_id: CurationLeaseId,
    event_kind: &'static str,
) -> Result<bool, MemoryStoreError> {
    let stored: Option<(String, String)> = connection
        .query_row(
            "SELECT lease_id, event_kind FROM curation_events WHERE event_id = ?1",
            [event_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(stored.as_ref().is_some_and(|(stored_lease, stored_kind)| {
        stored_lease == &lease_id.to_string() && stored_kind == event_kind
    }))
}

fn curation_identity_was_used(
    connection: &Connection,
    lease_id: CurationLeaseId,
    event_id: EventId,
) -> Result<bool, MemoryStoreError> {
    connection
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM curation_events
                WHERE lease_id = ?1 OR event_id = ?2
             )",
            params![lease_id.to_string(), event_id.to_string()],
            |row| row.get(0),
        )
        .map_err(Into::into)
}

fn append_curation_event(
    transaction: &Transaction<'_>,
    event_id: EventId,
    lease: &CurationLease,
    event_kind: &'static str,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let payload_json = checked_json(&curation_event_payload(lease))?;
    transaction.execute(
        "INSERT INTO curation_events(
            event_id, conversation_id, lease_id, event_kind,
            occurred_at_ms, payload_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            event_id.to_string(),
            lease.conversation_id.to_string(),
            lease.lease_id.to_string(),
            event_kind,
            occurred_at_ms,
            payload_json
        ],
    )?;
    Ok(())
}

fn curation_event_payload(lease: &CurationLease) -> CurationEventPayload {
    let sources = lease
        .messages
        .iter()
        .map(|message| CurationEventSource {
            message_id: message.message_id,
            integrity_sha256: message.integrity_sha256,
        })
        .collect::<Vec<_>>();
    CurationEventPayload {
        lease_id: lease.lease_id,
        conversation_id: lease.conversation_id,
        after_seq: lease.after_seq,
        through_seq: lease.through_seq,
        source_selection: lease.source_selection,
        claimed_at_ms: lease.claimed_at_ms,
        expires_at_ms: lease.expires_at_ms,
        sources,
        settlement_sha256: None,
        topic_ids: Vec::new(),
    }
}

fn curation_settlement_digest(
    proposals: &[CurationProposal],
    applicability: &ClaimApplicability,
    policy: CurationPolicy,
) -> Result<Sha256Digest, MemoryStoreError> {
    if proposals.len() > MAX_SOURCES {
        return Err(MemoryStoreError::InvalidInput("curation proposal count"));
    }
    digest_json(&("curation-settlement-v1", proposals, applicability, policy))
}

fn load_committed_curation_settlement(
    connection: &Connection,
    lease_id: CurationLeaseId,
    event_id: EventId,
    settlement_sha256: Sha256Digest,
) -> Result<Vec<MemoryTopic>, MemoryStoreError> {
    let stored: Option<(String, String, i64, String)> = connection
        .query_row(
            "SELECT conversation_id, event_kind, occurred_at_ms, payload_json
             FROM curation_events WHERE event_id = ?1 AND lease_id = ?2",
            params![event_id.to_string(), lease_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((conversation_id, event_kind, occurred_at_ms, payload_json)) = stored else {
        return Err(MemoryStoreError::StaleRevision);
    };
    let event = StoredCurationEvent {
        event_id: event_id.to_string(),
        conversation_id,
        lease_id: lease_id.to_string(),
        event_kind,
        occurred_at_ms,
        payload_json,
    };
    let (_, payload) = audit_curation_event(connection, &event)?;
    if event.event_kind != "settled" || payload.settlement_sha256 != Some(settlement_sha256) {
        return Err(MemoryStoreError::StaleRevision);
    }
    payload
        .topic_ids
        .into_iter()
        .map(|topic_id| load_memory_topic(connection, topic_id))
        .collect()
}

fn append_curation_settlement_event(
    transaction: &Transaction<'_>,
    event_id: EventId,
    lease: &CurationLease,
    settlement_sha256: Sha256Digest,
    topic_ids: &[MemoryTopicId],
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let mut payload = curation_event_payload(lease);
    payload.settlement_sha256 = Some(settlement_sha256);
    payload.topic_ids = topic_ids.to_vec();
    transaction.execute(
        "INSERT INTO curation_events(
            event_id, conversation_id, lease_id, event_kind,
            occurred_at_ms, payload_json
         ) VALUES (?1, ?2, ?3, 'settled', ?4, ?5)",
        params![
            event_id.to_string(),
            lease.conversation_id.to_string(),
            lease.lease_id.to_string(),
            occurred_at_ms,
            checked_json(&payload)?
        ],
    )?;
    Ok(())
}

fn settle_curation_watermark(
    transaction: &Transaction<'_>,
    lease: &CurationLease,
) -> Result<(), MemoryStoreError> {
    let changed = transaction.execute(
        "UPDATE curation_states
         SET watermark_seq = ?1, lease_id = NULL, lease_claimed_at_ms = NULL,
             lease_expires_at_ms = NULL, lease_through_seq = NULL
         WHERE conversation_id = ?2 AND lease_id = ?3
           AND watermark_seq = ?4 AND lease_through_seq = ?1",
        params![
            u64_to_i64(lease.through_seq)?,
            lease.conversation_id.to_string(),
            lease.lease_id.to_string(),
            u64_to_i64(lease.after_seq)?
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn prepare_curated_proposal_context(
    transaction: &Transaction<'_>,
    lease: &CurationLease,
    proposal: &CurationProposal,
    applicability: &ClaimApplicability,
) -> Result<CuratedProposalContext, MemoryStoreError> {
    if !valid_topic_key(&proposal.topic_key)
        || !valid_text(&proposal.content, MAX_RECORD_BYTES)
        || !valid_text(&proposal.confidence_reason, 16 * 1024)
        || proposal.source_message_ids.is_empty()
        || proposal.source_message_ids.len() > MAX_SOURCES
        || proposal.confidence_micros > 1_000_000
        || proposal.importance_micros > 1_000_000
    {
        return Err(MemoryStoreError::InvalidInput("curation proposal"));
    }
    reject_secret(&proposal.content)?;
    reject_secret(&proposal.confidence_reason)?;
    let requested = proposal
        .source_message_ids
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    if requested.len() != proposal.source_message_ids.len()
        || proposal
            .source_message_ids
            .iter()
            .any(|message_id| !message_id.is_v7())
    {
        return Err(MemoryStoreError::InvalidInput("curation proposal sources"));
    }

    let mut sources = Vec::with_capacity(requested.len());
    let mut canonical_source_ids = Vec::with_capacity(requested.len());
    let mut explicit_owner = false;
    for message in &lease.messages {
        if !requested.contains(&message.message_id.to_string()) {
            continue;
        }
        if message.role != MessageRole::Owner {
            return Err(MemoryStoreError::InvalidInput("curation source role"));
        }
        let disposition_kind = message_disposition_kind(transaction, message.message_id)?;
        explicit_owner |= disposition_kind == "control";
        canonical_source_ids.push(message.message_id);
        sources.push(RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: message.message_id.to_string(),
            source_sha256: message.integrity_sha256,
            provenance: "curation-owner-message-v1".into(),
        });
    }
    if sources.len() != requested.len() {
        return Err(MemoryStoreError::InvalidInput(
            "curation source outside lease",
        ));
    }

    let (scope, derived_applicability) =
        curated_topic_scope(&lease.scope, proposal.scope_kind, applicability)?;
    validate_record_scope(proposal.scope_kind, &scope, &derived_applicability)?;
    ensure_applicability_scope(transaction, &scope, &derived_applicability)?;
    let mut canonical_proposal = proposal.clone();
    canonical_proposal.source_message_ids = canonical_source_ids;
    let normalized_content_sha256 = normalized_claim_digest(&proposal.content)?;
    let topic_identity_sha256 = topic_identity_digest(
        &proposal.topic_key,
        proposal.scope_kind,
        &scope,
        &derived_applicability,
    )?;
    Ok(CuratedProposalContext {
        proposal: canonical_proposal,
        scope,
        applicability: derived_applicability,
        sources,
        explicit_owner,
        topic_identity_sha256,
        normalized_content_sha256,
    })
}

fn message_disposition_kind(
    connection: &Connection,
    message_id: MessageId,
) -> Result<String, MemoryStoreError> {
    connection
        .query_row(
            "SELECT d.kind FROM inbox i JOIN dispositions d
               ON d.inbox_entry_id = i.inbox_entry_id
             WHERE i.source_message_id = ?1",
            [message_id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::DispositionDoesNotAuthorizeMemory)
}

fn curated_topic_scope(
    lease_scope: &ContextScope,
    scope_kind: MemoryScope,
    applicability: &ClaimApplicability,
) -> Result<(ContextScope, ClaimApplicability), MemoryStoreError> {
    let (scope, applicability) = match scope_kind {
        MemoryScope::Conversation => (lease_scope.clone(), applicability.clone()),
        MemoryScope::Project => (
            ContextScope {
                owner_id: lease_scope.owner_id,
                profile_id: lease_scope.profile_id,
                project_id: lease_scope.project_id,
                conversation_id: None,
            },
            applicability.clone(),
        ),
        MemoryScope::Profile => (
            ContextScope {
                owner_id: lease_scope.owner_id,
                profile_id: lease_scope.profile_id,
                project_id: None,
                conversation_id: None,
            },
            ClaimApplicability::default(),
        ),
        MemoryScope::Task | MemoryScope::OwnerGlobal => {
            return Err(MemoryStoreError::InvalidInput("automatic memory scope"));
        }
    };
    Ok((scope, applicability))
}

fn valid_topic_key(value: &str) -> bool {
    value.len() <= 128
        && !value.is_empty()
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'_' | b'-')
                })
        })
}

fn normalized_claim_digest(value: &str) -> Result<Sha256Digest, MemoryStoreError> {
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return Err(MemoryStoreError::InvalidInput("normalized memory content"));
    }
    Ok(Sha256Digest::hash(normalized.as_bytes()))
}

fn topic_identity_digest(
    topic_key: &str,
    scope_kind: MemoryScope,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "memory-topic-identity-v1",
        topic_key,
        scope_kind,
        scope.owner_id,
        scope.profile_id,
        scope.project_id,
        scope.conversation_id,
        applicability.task_id,
        applicability.branch_id,
    ))
}

fn digest_memory_topic(topic: &MemoryTopic) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        topic.topic_id,
        &topic.topic_key,
        topic.scope_kind,
        &topic.scope,
        &topic.applicability,
        topic.current_memory,
        topic.pending_memory,
        topic.recurrence_count,
        topic.independent_conversation_count,
        topic.explicit_owner,
        topic.lifecycle,
        topic.created_at_ms,
        topic.last_reinforced_at_ms,
    ))
}

fn memory_revision_ref(record: &MemoryRecord) -> MemoryRevisionRef {
    MemoryRevisionRef {
        memory_id: record.memory_id,
        version: record.version,
        integrity_sha256: record.integrity_sha256,
    }
}

fn load_memory_topic_by_identity(
    connection: &Connection,
    identity_sha256: Sha256Digest,
) -> Result<Option<MemoryTopic>, MemoryStoreError> {
    let topic_id: Option<String> = connection
        .query_row(
            "SELECT topic_id FROM memory_topics WHERE topic_identity_sha256 = ?1",
            [identity_sha256.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    topic_id
        .map(|value| load_memory_topic(connection, parse_memory_topic_id(&value)?))
        .transpose()
}

fn load_memory_topic(
    connection: &Connection,
    topic_id: MemoryTopicId,
) -> Result<MemoryTopic, MemoryStoreError> {
    let topic = load_memory_topic_projection(connection, topic_id)?;
    verify_topic_memory_link(connection, &topic, topic.current_memory, false)?;
    if let Some(pending) = topic.pending_memory {
        verify_topic_memory_link(connection, &topic, pending, true)?;
    }
    Ok(topic)
}

fn load_memory_topic_projection(
    connection: &Connection,
    topic_id: MemoryTopicId,
) -> Result<MemoryTopic, MemoryStoreError> {
    let stored: StoredTopicProjection = connection
        .query_row(
            "SELECT topic_identity_sha256, topic_key, scope_kind,
                    current_memory_id, current_memory_version, current_memory_sha256,
                    pending_memory_id, pending_memory_version, pending_memory_sha256,
                    recurrence_count, independent_conversation_count, explicit_owner,
                    lifecycle, created_at_ms, last_reinforced_at_ms,
                    record_json, integrity_sha256
             FROM memory_topics WHERE topic_id = ?1",
            [topic_id.to_string()],
            stored_topic_projection,
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let topic: MemoryTopic = serde_json::from_str(&stored.record_json)?;
    let stored_digest = decode_digest(&stored.integrity_sha256)?;
    let identity_sha256 = decode_digest(&stored.topic_identity_sha256)?;
    if topic.topic_id != topic_id
        || topic.integrity_sha256 != stored_digest
        || digest_memory_topic(&topic)? != stored_digest
        || !stored.matches(&topic)?
        || topic_identity_digest(
            &topic.topic_key,
            topic.scope_kind,
            &topic.scope,
            &topic.applicability,
        )? != identity_sha256
        || topic.recurrence_count == 0
        || topic.independent_conversation_count == 0
        || topic.independent_conversation_count > topic.recurrence_count
        || topic.created_at_ms < 0
        || topic.last_reinforced_at_ms < topic.created_at_ms
        || topic.pending_memory == Some(topic.current_memory)
        || topic.lifecycle != MemoryLifecycle::Current && topic.pending_memory.is_some()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    validate_record_scope(topic.scope_kind, &topic.scope, &topic.applicability)
        .map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    Ok(topic)
}

fn verify_topic_memory_link(
    connection: &Connection,
    topic: &MemoryTopic,
    reference: MemoryRevisionRef,
    pending: bool,
) -> Result<(), MemoryStoreError> {
    let record = load_memory_version(connection, reference.memory_id, reference.version)?;
    let Some((head_version, head_state)) = memory_head(connection, reference.memory_id)? else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let current = load_memory_version(
        connection,
        topic.current_memory.memory_id,
        topic.current_memory.version,
    )?;
    if record.integrity_sha256 != reference.integrity_sha256
        || record.scope_kind != topic.scope_kind
        || record.scope != topic.scope
        || record.applicability != topic.applicability
        || record.kind != current.kind
        || head_version != reference.version
        || head_state.lifecycle
            != if pending {
                MemoryLifecycle::Current
            } else {
                topic.lifecycle
            }
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn stored_topic_projection(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredTopicProjection> {
    Ok(StoredTopicProjection {
        topic_identity_sha256: row.get(0)?,
        topic_key: row.get(1)?,
        scope_kind: row.get(2)?,
        current_memory_id: row.get(3)?,
        current_memory_version: row.get(4)?,
        current_memory_sha256: row.get(5)?,
        pending_memory_id: row.get(6)?,
        pending_memory_version: row.get(7)?,
        pending_memory_sha256: row.get(8)?,
        recurrence_count: row.get(9)?,
        independent_conversation_count: row.get(10)?,
        explicit_owner: row.get(11)?,
        lifecycle: row.get(12)?,
        created_at_ms: row.get(13)?,
        last_reinforced_at_ms: row.get(14)?,
        record_json: row.get(15)?,
        integrity_sha256: row.get(16)?,
    })
}

impl StoredTopicProjection {
    fn matches(&self, topic: &MemoryTopic) -> Result<bool, MemoryStoreError> {
        let pending = match (
            &self.pending_memory_id,
            self.pending_memory_version,
            &self.pending_memory_sha256,
        ) {
            (None, None, None) => None,
            (Some(memory_id), Some(version), Some(digest)) => Some(MemoryRevisionRef {
                memory_id: parse_memory_id(memory_id)?,
                version: u64::try_from(version)
                    .map_err(|_| MemoryStoreError::InvalidStoredValue("topic memory version"))?,
                integrity_sha256: decode_digest(digest)?,
            }),
            _ => return Err(MemoryStoreError::IntegrityMismatch),
        };
        Ok(self.topic_key == topic.topic_key
            && self.scope_kind == encode_memory_scope(topic.scope_kind)
            && self.current_memory_id == topic.current_memory.memory_id.to_string()
            && self.current_memory_version == u64_to_i64(topic.current_memory.version)?
            && decode_digest(&self.current_memory_sha256)? == topic.current_memory.integrity_sha256
            && pending == topic.pending_memory
            && self.recurrence_count == u64_to_i64(topic.recurrence_count)?
            && self.independent_conversation_count
                == u64_to_i64(topic.independent_conversation_count)?
            && self.explicit_owner == bool_to_i64(topic.explicit_owner)
            && self.lifecycle == encode_lifecycle(topic.lifecycle)
            && self.created_at_ms == topic.created_at_ms
            && self.last_reinforced_at_ms == topic.last_reinforced_at_ms)
    }
}

fn write_memory_topic(
    transaction: &Transaction<'_>,
    topic: &MemoryTopic,
    expected_integrity_sha256: Option<Sha256Digest>,
) -> Result<(), MemoryStoreError> {
    let identity_sha256 = topic_identity_digest(
        &topic.topic_key,
        topic.scope_kind,
        &topic.scope,
        &topic.applicability,
    )?;
    let (pending_id, pending_version, pending_sha256) =
        topic
            .pending_memory
            .map_or((None, None, None), |reference| {
                (
                    Some(reference.memory_id.to_string()),
                    i64::try_from(reference.version).ok(),
                    Some(reference.integrity_sha256.as_bytes().to_vec()),
                )
            });
    let record_json = checked_json(topic)?;
    let changed = if let Some(expected_digest) = expected_integrity_sha256 {
        transaction.execute(
            "UPDATE memory_topics SET
                current_memory_id = ?2, current_memory_version = ?3,
                current_memory_sha256 = ?4, pending_memory_id = ?5,
                pending_memory_version = ?6, pending_memory_sha256 = ?7,
                recurrence_count = ?8, independent_conversation_count = ?9,
                explicit_owner = ?10, lifecycle = ?11,
                created_at_ms = ?12, last_reinforced_at_ms = ?13,
                record_json = ?14, integrity_sha256 = ?15
             WHERE topic_id = ?1 AND topic_identity_sha256 = ?16
               AND integrity_sha256 = ?17",
            params![
                topic.topic_id.to_string(),
                topic.current_memory.memory_id.to_string(),
                u64_to_i64(topic.current_memory.version)?,
                topic.current_memory.integrity_sha256.as_bytes().as_slice(),
                pending_id,
                pending_version,
                pending_sha256,
                u64_to_i64(topic.recurrence_count)?,
                u64_to_i64(topic.independent_conversation_count)?,
                bool_to_i64(topic.explicit_owner),
                encode_lifecycle(topic.lifecycle),
                topic.created_at_ms,
                topic.last_reinforced_at_ms,
                record_json,
                topic.integrity_sha256.as_bytes().as_slice(),
                identity_sha256.as_bytes().as_slice(),
                expected_digest.as_bytes().as_slice()
            ],
        )?
    } else {
        transaction.execute(
            "INSERT INTO memory_topics(
                topic_id, topic_identity_sha256, topic_key, scope_kind,
                current_memory_id, current_memory_version, current_memory_sha256,
                pending_memory_id, pending_memory_version, pending_memory_sha256,
                recurrence_count, independent_conversation_count, explicit_owner,
                lifecycle, created_at_ms, last_reinforced_at_ms,
                record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                       ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                topic.topic_id.to_string(),
                identity_sha256.as_bytes().as_slice(),
                topic.topic_key,
                encode_memory_scope(topic.scope_kind),
                topic.current_memory.memory_id.to_string(),
                u64_to_i64(topic.current_memory.version)?,
                topic.current_memory.integrity_sha256.as_bytes().as_slice(),
                pending_id,
                pending_version,
                pending_sha256,
                u64_to_i64(topic.recurrence_count)?,
                u64_to_i64(topic.independent_conversation_count)?,
                bool_to_i64(topic.explicit_owner),
                encode_lifecycle(topic.lifecycle),
                topic.created_at_ms,
                topic.last_reinforced_at_ms,
                record_json,
                topic.integrity_sha256.as_bytes().as_slice()
            ],
        )?
    };
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn apply_curation_proposals(
    transaction: &Transaction<'_>,
    lease: &CurationLease,
    proposals: &[CurationProposal],
    applicability: &ClaimApplicability,
    now_ms: i64,
    _policy: CurationPolicy,
) -> Result<Vec<AppliedTopic>, MemoryStoreError> {
    let mut identities = BTreeSet::new();
    let mut applied = Vec::with_capacity(proposals.len());
    for proposal in proposals {
        let context =
            prepare_curated_proposal_context(transaction, lease, proposal, applicability)?;
        if !identities.insert(context.topic_identity_sha256.to_hex()) {
            return Err(MemoryStoreError::InvalidInput(
                "duplicate topic in settlement",
            ));
        }
        let existing = load_memory_topic_by_identity(transaction, context.topic_identity_sha256)?;
        let topic = match (context.proposal.relation, existing) {
            (CurationRelation::New, None) => {
                apply_new_curated_topic(transaction, &context, now_ms)?
            }
            (CurationRelation::Reinforce, Some(topic)) => apply_curated_reinforcement(
                transaction,
                topic,
                &context,
                lease.conversation_id,
                now_ms,
            )?,
            (CurationRelation::Update, Some(topic)) => {
                apply_curated_update(transaction, topic, &context, lease.conversation_id, now_ms)?
            }
            (CurationRelation::Dispute, Some(topic)) => {
                apply_curated_dispute(transaction, topic, &context, lease.conversation_id, now_ms)?
            }
            _ => return Err(MemoryStoreError::InvalidInput("curation relation")),
        };
        applied.push(AppliedTopic {
            topic,
            proposal: context.proposal,
            sources: context.sources,
            normalized_content_sha256: context.normalized_content_sha256,
        });
    }
    Ok(applied)
}

fn apply_new_curated_topic(
    transaction: &Transaction<'_>,
    context: &CuratedProposalContext,
    now_ms: i64,
) -> Result<MemoryTopic, MemoryStoreError> {
    let (authority, state, sources) = if context.explicit_owner {
        (
            MemoryAuthority::OwnerExplicit,
            MemoryState::OWNER_APPROVED,
            curated_control_sources(transaction, &context.sources)?,
        )
    } else {
        (
            MemoryAuthority::ModelProposal,
            MemoryState::MODEL_CANDIDATE,
            context.sources.clone(),
        )
    };
    let memory = insert_curated_memory(
        transaction,
        context,
        sources,
        authority,
        state,
        None,
        now_ms,
    )?;
    let mut topic = MemoryTopic {
        topic_id: MemoryTopicId::new(),
        topic_key: context.proposal.topic_key.clone(),
        scope_kind: context.proposal.scope_kind,
        scope: context.scope.clone(),
        applicability: context.applicability.clone(),
        current_memory: memory_revision_ref(&memory),
        pending_memory: None,
        recurrence_count: 1,
        independent_conversation_count: 1,
        explicit_owner: context.explicit_owner,
        lifecycle: MemoryLifecycle::Current,
        created_at_ms: now_ms,
        last_reinforced_at_ms: now_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    topic.integrity_sha256 = digest_memory_topic(&topic)?;
    write_memory_topic(transaction, &topic, None)?;
    Ok(topic)
}

fn apply_curated_reinforcement(
    transaction: &Transaction<'_>,
    mut topic: MemoryTopic,
    context: &CuratedProposalContext,
    conversation_id: ConversationId,
    now_ms: i64,
) -> Result<MemoryTopic, MemoryStoreError> {
    let expected_topic_digest = topic.integrity_sha256;
    let current = current_topic_memory(transaction, &topic)?;
    if topic.lifecycle != MemoryLifecycle::Current
        || topic.pending_memory.is_some()
        || current.kind != context.proposal.kind
        || normalized_claim_digest(&current.content)? != context.normalized_content_sha256
    {
        return Err(MemoryStoreError::InvalidInput("curation reinforcement"));
    }
    advance_topic_counts(transaction, &mut topic, conversation_id, now_ms)?;
    if context.explicit_owner
        && (current.authority != MemoryAuthority::OwnerExplicit
            || current.state != MemoryState::OWNER_APPROVED)
    {
        let replacement = insert_curated_memory(
            transaction,
            context,
            curated_control_sources(transaction, &context.sources)?,
            MemoryAuthority::OwnerExplicit,
            MemoryState::OWNER_APPROVED,
            Some(topic.current_memory),
            now_ms,
        )?;
        topic.current_memory = memory_revision_ref(&replacement);
        topic.explicit_owner = true;
    } else if !current.state.is_recallable() && inferred_topic_can_be_recalled(&topic, &current) {
        transition_curated_memory(
            transaction,
            topic.current_memory,
            MemoryState {
                admission: MemoryAdmission::Recallable,
                verification: MemoryVerification::Unverified,
                lifecycle: MemoryLifecycle::Current,
            },
            now_ms,
            EventId::new(),
        )?;
    }
    topic.explicit_owner |= context.explicit_owner;
    topic.integrity_sha256 = digest_memory_topic(&topic)?;
    write_memory_topic(transaction, &topic, Some(expected_topic_digest))?;
    Ok(topic)
}

fn apply_curated_update(
    transaction: &Transaction<'_>,
    mut topic: MemoryTopic,
    context: &CuratedProposalContext,
    conversation_id: ConversationId,
    now_ms: i64,
) -> Result<MemoryTopic, MemoryStoreError> {
    let expected_topic_digest = topic.integrity_sha256;
    let current = current_topic_memory(transaction, &topic)?;
    if topic.lifecycle != MemoryLifecycle::Current
        || topic.pending_memory.is_some()
        || current.kind != context.proposal.kind
        || normalized_claim_digest(&current.content)? == context.normalized_content_sha256
    {
        return Err(MemoryStoreError::InvalidInput("curation update"));
    }
    advance_topic_counts(transaction, &mut topic, conversation_id, now_ms)?;
    if context.explicit_owner {
        let replacement = insert_curated_memory(
            transaction,
            context,
            curated_control_sources(transaction, &context.sources)?,
            MemoryAuthority::OwnerExplicit,
            MemoryState::OWNER_APPROVED,
            Some(topic.current_memory),
            now_ms,
        )?;
        topic.current_memory = memory_revision_ref(&replacement);
        topic.explicit_owner = true;
    } else {
        let pending = insert_curated_memory(
            transaction,
            context,
            context.sources.clone(),
            MemoryAuthority::ModelProposal,
            MemoryState::MODEL_CANDIDATE,
            Some(topic.current_memory),
            now_ms,
        )?;
        topic.pending_memory = Some(memory_revision_ref(&pending));
    }
    topic.integrity_sha256 = digest_memory_topic(&topic)?;
    write_memory_topic(transaction, &topic, Some(expected_topic_digest))?;
    Ok(topic)
}

fn apply_curated_dispute(
    transaction: &Transaction<'_>,
    mut topic: MemoryTopic,
    context: &CuratedProposalContext,
    conversation_id: ConversationId,
    now_ms: i64,
) -> Result<MemoryTopic, MemoryStoreError> {
    let expected_topic_digest = topic.integrity_sha256;
    let current = current_topic_memory(transaction, &topic)?;
    if topic.lifecycle != MemoryLifecycle::Current
        || topic.pending_memory.is_some()
        || current.kind != context.proposal.kind
        || normalized_claim_digest(&current.content)? == context.normalized_content_sha256
    {
        return Err(MemoryStoreError::InvalidInput("curation dispute"));
    }
    let disputed_state = MemoryState {
        admission: MemoryAdmission::Candidate,
        verification: MemoryVerification::Disputed,
        lifecycle: MemoryLifecycle::Current,
    };
    let pending = insert_curated_memory(
        transaction,
        context,
        context.sources.clone(),
        MemoryAuthority::ModelProposal,
        MemoryState::MODEL_CANDIDATE,
        Some(topic.current_memory),
        now_ms,
    )?;
    transition_curated_memory(
        transaction,
        memory_revision_ref(&pending),
        disputed_state,
        now_ms,
        EventId::new(),
    )?;
    transition_curated_memory(
        transaction,
        topic.current_memory,
        disputed_state,
        now_ms,
        EventId::new(),
    )?;
    advance_topic_counts(transaction, &mut topic, conversation_id, now_ms)?;
    topic.pending_memory = Some(memory_revision_ref(&pending));
    topic.explicit_owner |= context.explicit_owner;
    topic.integrity_sha256 = digest_memory_topic(&topic)?;
    write_memory_topic(transaction, &topic, Some(expected_topic_digest))?;
    Ok(topic)
}

fn insert_curated_memory(
    transaction: &Transaction<'_>,
    context: &CuratedProposalContext,
    sources: Vec<RecordSource>,
    authority: MemoryAuthority,
    state: MemoryState,
    supersedes: Option<MemoryRevisionRef>,
    now_ms: i64,
) -> Result<MemoryRecord, MemoryStoreError> {
    let event_kind = match (authority, state) {
        (MemoryAuthority::ModelProposal, MemoryState::MODEL_CANDIDATE) => "memory.proposed",
        (MemoryAuthority::OwnerExplicit, MemoryState::OWNER_APPROVED) => "memory.remembered",
        _ => return Err(MemoryStoreError::InvalidInput("curated memory admission")),
    };
    let draft = MemoryDraft {
        memory_id: MemoryId::new(),
        expected_prior: None,
        scope_kind: context.proposal.scope_kind,
        scope: context.scope.clone(),
        applicability: context.applicability.clone(),
        kind: context.proposal.kind,
        content: context.proposal.content.clone(),
        sources,
        provenance: "automatic-curation-controller-v1".into(),
        derivation: None,
        authority,
        created_at_ms: now_ms,
        observed_at_ms: now_ms,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes,
        corrects: None,
    };
    insert_memory_version_in_transaction(
        transaction,
        &draft,
        state,
        EventId::new(),
        event_kind,
        MemorySourceValidation::CuratedOwnerMessages,
    )
}

fn curated_control_sources(
    connection: &Connection,
    sources: &[RecordSource],
) -> Result<Vec<RecordSource>, MemoryStoreError> {
    let mut retained = Vec::new();
    for source in sources {
        let message_id = parse_message_id(&source.source_id)?;
        if message_disposition_kind(connection, message_id)? == "control" {
            retained.push(source.clone());
        }
    }
    if retained.is_empty() {
        return Err(MemoryStoreError::DispositionDoesNotAuthorizeMemory);
    }
    Ok(retained)
}

fn current_topic_memory(
    connection: &Connection,
    topic: &MemoryTopic,
) -> Result<MemoryRecord, MemoryStoreError> {
    let reference = topic.current_memory;
    let Some((version, state)) = memory_head(connection, reference.memory_id)? else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let mut record = load_memory_version(connection, reference.memory_id, reference.version)?;
    if version != reference.version || record.integrity_sha256 != reference.integrity_sha256 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    record.state = state;
    Ok(record)
}

fn advance_topic_counts(
    connection: &Connection,
    topic: &mut MemoryTopic,
    conversation_id: ConversationId,
    now_ms: i64,
) -> Result<(), MemoryStoreError> {
    topic.recurrence_count = topic
        .recurrence_count
        .checked_add(1)
        .ok_or(MemoryStoreError::InvalidInput("topic recurrence"))?;
    let seen: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM topic_observations
            WHERE topic_id = ?1 AND conversation_id = ?2
         )",
        params![topic.topic_id.to_string(), conversation_id.to_string()],
        |row| row.get(0),
    )?;
    if !seen {
        topic.independent_conversation_count = topic
            .independent_conversation_count
            .checked_add(1)
            .ok_or(MemoryStoreError::InvalidInput("topic conversation count"))?;
    }
    topic.last_reinforced_at_ms = now_ms;
    Ok(())
}

fn inferred_topic_can_be_recalled(topic: &MemoryTopic, current: &MemoryRecord) -> bool {
    topic.independent_conversation_count >= 2
        && !(topic.scope_kind == MemoryScope::Project
            && current.kind == MemoryKind::Fact
            && topic.applicability.workspace_revision.is_none())
}

fn validate_memory_topic_review(review: &MemoryTopicReview) -> Result<(), MemoryStoreError> {
    if !review.topic_id.is_v7()
        || !review.authorizing_owner_id.is_v7()
        || !review.event_id.is_v7()
        || !valid_memory_revision_ref(review.expected_current)
        || !valid_memory_revision_ref(review.expected_pending)
        || review.expected_current.memory_id == review.expected_pending.memory_id
        || review.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("memory topic review"));
    }
    Ok(())
}

fn append_topic_review_event(
    transaction: &Transaction<'_>,
    review: &MemoryTopicReview,
    before: &MemoryTopic,
    after: &MemoryTopic,
) -> Result<(), MemoryStoreError> {
    let mut record = TopicReviewEventRecord {
        review: review.clone(),
        before: before.clone(),
        after: after.clone(),
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_topic_review_event(&record)?;
    transaction.execute(
        "INSERT INTO topic_review_events(
            event_id, topic_id, owner_id, decision, occurred_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            review.event_id.to_string(),
            review.topic_id.to_string(),
            review.authorizing_owner_id.to_string(),
            encode_topic_review_decision(review.decision),
            review.occurred_at_ms,
            checked_json(&record)?,
            record.integrity_sha256.as_bytes().as_slice()
        ],
    )?;
    Ok(())
}

fn digest_topic_review_event(
    record: &TopicReviewEventRecord,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(&record.review, &record.before, &record.after))
}

const fn encode_topic_review_decision(value: MemoryTopicReviewDecision) -> &'static str {
    match value {
        MemoryTopicReviewDecision::AcceptPending => "accept_pending",
        MemoryTopicReviewDecision::RetainCurrent => "retain_current",
    }
}

fn accept_pending_topic_memory(
    transaction: &Transaction<'_>,
    topic: &mut MemoryTopic,
    review: &MemoryTopicReview,
) -> Result<(), MemoryStoreError> {
    let replacement = transition_curated_memory(
        transaction,
        review.expected_pending,
        MemoryState::OWNER_APPROVED,
        review.occurred_at_ms,
        review.event_id,
    )?;
    if replacement.supersedes != Some(review.expected_current) {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    supersede_other_memory(
        transaction,
        review.expected_current,
        &replacement,
        review.occurred_at_ms,
    )?;
    topic.current_memory = memory_revision_ref(&replacement);
    topic.pending_memory = None;
    Ok(())
}

fn retain_current_topic_memory(
    transaction: &Transaction<'_>,
    topic: &mut MemoryTopic,
    review: &MemoryTopicReview,
) -> Result<(), MemoryStoreError> {
    let pending = current_memory_for_reference(transaction, review.expected_pending)?;
    transition_curated_memory(
        transaction,
        review.expected_pending,
        MemoryState {
            admission: MemoryAdmission::Candidate,
            verification: pending.state.verification,
            lifecycle: MemoryLifecycle::Rejected,
        },
        review.occurred_at_ms,
        review.event_id,
    )?;
    let current = current_memory_for_reference(transaction, review.expected_current)?;
    if current.state.verification == MemoryVerification::Disputed {
        transition_curated_memory(
            transaction,
            review.expected_current,
            MemoryState::OWNER_APPROVED,
            review.occurred_at_ms,
            EventId::new(),
        )?;
    }
    topic.pending_memory = None;
    Ok(())
}

fn current_memory_for_reference(
    connection: &Connection,
    reference: MemoryRevisionRef,
) -> Result<MemoryRecord, MemoryStoreError> {
    let Some((version, state)) = memory_head(connection, reference.memory_id)? else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let mut record = load_memory_version(connection, reference.memory_id, reference.version)?;
    if version != reference.version || record.integrity_sha256 != reference.integrity_sha256 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    record.state = state;
    Ok(record)
}

fn transition_curated_memory(
    transaction: &Transaction<'_>,
    reference: MemoryRevisionRef,
    new_state: MemoryState,
    occurred_at_ms: i64,
    event_id: EventId,
) -> Result<MemoryRecord, MemoryStoreError> {
    let Some((version, current_state)) = memory_head(transaction, reference.memory_id)? else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let mut record = load_memory_version(transaction, reference.memory_id, reference.version)?;
    if version != reference.version || record.integrity_sha256 != reference.integrity_sha256 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let event_kind = memory_state_event_kind(current_state, new_state);
    transition_head_state(
        transaction,
        "memory",
        &reference.memory_id.to_string(),
        version,
        current_state,
        new_state,
        occurred_at_ms,
    )?;
    record.state = new_state;
    replace_memory_index(transaction, &record, current_state.is_recallable())?;
    append_memory_event(transaction, event_id, &record, event_kind, occurred_at_ms)?;
    Ok(record)
}

fn insert_topic_observations(
    transaction: &Transaction<'_>,
    settlement_event_id: EventId,
    lease: &CurationLease,
    applied: &[AppliedTopic],
    observed_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    for (ordinal, operation) in applied.iter().enumerate() {
        let proposal_ordinal = u32::try_from(ordinal)
            .map_err(|_| MemoryStoreError::InvalidInput("curation proposal count"))?;
        let mut record = TopicObservationRecord {
            observation_id: EventId::new(),
            settlement_event_id,
            proposal_ordinal,
            topic_id: operation.topic.topic_id,
            lease_id: lease.lease_id,
            conversation_id: lease.conversation_id,
            relation: operation.proposal.relation,
            normalized_content_sha256: operation.normalized_content_sha256,
            proposal: operation.proposal.clone(),
            sources: operation.sources.clone(),
            observed_at_ms,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        record.integrity_sha256 = digest_topic_observation(&record)?;
        transaction.execute(
            "INSERT INTO topic_observations(
                observation_id, settlement_event_id, proposal_ordinal,
                topic_id, lease_id, conversation_id, relation,
                normalized_content_sha256, observed_at_ms,
                record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                record.observation_id.to_string(),
                settlement_event_id.to_string(),
                i64::from(proposal_ordinal),
                record.topic_id.to_string(),
                lease.lease_id.to_string(),
                lease.conversation_id.to_string(),
                encode_curation_relation(record.relation),
                record.normalized_content_sha256.as_bytes().as_slice(),
                observed_at_ms,
                checked_json(&record)?,
                record.integrity_sha256.as_bytes().as_slice()
            ],
        )?;
    }
    Ok(())
}

fn digest_topic_observation(
    record: &TopicObservationRecord,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        record.observation_id,
        record.settlement_event_id,
        record.proposal_ordinal,
        record.topic_id,
        record.lease_id,
        record.conversation_id,
        record.relation,
        record.normalized_content_sha256,
        &record.proposal,
        &record.sources,
        record.observed_at_ms,
    ))
}

const fn encode_curation_relation(value: CurationRelation) -> &'static str {
    match value {
        CurationRelation::New => "new",
        CurationRelation::Reinforce => "reinforce",
        CurationRelation::Update => "update",
        CurationRelation::Dispute => "dispute",
    }
}

fn clear_curation_lease(
    transaction: &Transaction<'_>,
    lease: &CurationLease,
) -> Result<(), MemoryStoreError> {
    let changed = transaction.execute(
        "UPDATE curation_states
         SET lease_id = NULL, lease_claimed_at_ms = NULL,
             lease_expires_at_ms = NULL, lease_through_seq = NULL
         WHERE conversation_id = ?1 AND lease_id = ?2
           AND watermark_seq = ?3 AND lease_through_seq = ?4",
        params![
            lease.conversation_id.to_string(),
            lease.lease_id.to_string(),
            u64_to_i64(lease.after_seq)?,
            u64_to_i64(lease.through_seq)?
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn expire_curation_leases(
    transaction: &Transaction<'_>,
    now_ms: i64,
) -> Result<(), MemoryStoreError> {
    expire_scoped_curation_leases(transaction, now_ms, None)
}

fn expire_scoped_curation_leases(
    transaction: &Transaction<'_>,
    now_ms: i64,
    conversation_id: Option<ConversationId>,
) -> Result<(), MemoryStoreError> {
    let mut statement = transaction.prepare(
        "SELECT lease_id FROM curation_states
         WHERE lease_id IS NOT NULL AND lease_expires_at_ms <= ?1
           AND (?2 IS NULL OR conversation_id = ?2)
         ORDER BY conversation_id",
    )?;
    let lease_ids = statement
        .query_map(
            params![now_ms, conversation_id.map(|id| id.to_string())],
            |row| row.get::<_, String>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    for lease_text in lease_ids {
        let lease_id = parse_curation_lease_id(&lease_text)?;
        let lease = load_active_curation_lease(transaction, lease_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        append_curation_event(transaction, EventId::new(), &lease, "expired", now_ms)?;
        clear_curation_lease(transaction, &lease)?;
    }
    Ok(())
}

fn load_conversation_record(
    connection: &Connection,
    conversation_id: ConversationId,
) -> Result<ConversationRecord, MemoryStoreError> {
    if !conversation_id.is_v7() {
        return Err(MemoryStoreError::InvalidInput("conversation identity"));
    }
    let record_json: String = connection
        .query_row(
            "SELECT record_json FROM conversations WHERE conversation_id = ?1",
            [conversation_id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: ConversationRecord = serde_json::from_str(&record_json)?;
    ensure_conversation_scope(connection, conversation_id, &record.scope)?;
    Ok(record)
}

fn ensure_conversation_scope(
    connection: &Connection,
    conversation_id: ConversationId,
    expected_scope: &ContextScope,
) -> Result<(), MemoryStoreError> {
    let stored: StoredConversationProjection = connection
        .query_row(
            "SELECT initial_branch_id, owner_id, profile_id, project_id,
                    temporary, contribution_enabled, created_at_ms,
                    record_json, integrity_sha256
             FROM conversations WHERE conversation_id = ?1",
            [conversation_id.to_string()],
            |row| {
                Ok(StoredConversationProjection {
                    initial_branch_id: row.get(0)?,
                    owner_id: row.get(1)?,
                    profile_id: row.get(2)?,
                    project_id: row.get(3)?,
                    temporary: row.get(4)?,
                    contribution_enabled: row.get(5)?,
                    created_at_ms: row.get(6)?,
                    record_json: row.get(7)?,
                    integrity_sha256: row.get(8)?,
                })
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: ConversationRecord = serde_json::from_str(&stored.record_json)?;
    let stored_digest = decode_digest(&stored.integrity_sha256)?;
    let initial_branch = load_branch_record(connection, record.initial_branch_id)?;
    let initial_branch_matches = initial_branch.conversation_id == conversation_id
        && initial_branch.parent_branch_id.is_none()
        && initial_branch.forked_from_message_id.is_none()
        && initial_branch.created_at_ms == record.created_at_ms;
    if record.conversation_id != conversation_id
        || &record.scope != expected_scope
        || Sha256Digest::hash(stored.record_json.as_bytes()) != stored_digest
        || !stored.matches(&record)
        || !initial_branch_matches
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

struct StoredConversationProjection {
    initial_branch_id: String,
    owner_id: String,
    profile_id: Option<String>,
    project_id: Option<String>,
    temporary: i64,
    contribution_enabled: i64,
    created_at_ms: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

impl StoredConversationProjection {
    fn matches(&self, record: &ConversationRecord) -> bool {
        self.initial_branch_id == record.initial_branch_id.to_string()
            && self.owner_id == record.scope.owner_id.to_string()
            && self.profile_id == record.scope.profile_id.map(|value| value.to_string())
            && self.project_id == record.scope.project_id.map(|value| value.to_string())
            && self.temporary == bool_to_i64(record.temporary)
            && self.contribution_enabled == bool_to_i64(record.contribution_enabled)
            && self.created_at_ms == record.created_at_ms
    }
}

fn validate_conversation_create(create: &ConversationCreate) -> Result<(), MemoryStoreError> {
    if !create.conversation_id.is_v7()
        || !create.initial_branch_id.is_v7()
        || create.created_at_ms < 0
        || create.scope.conversation_id != Some(create.conversation_id)
        || create.scope.profile_id.is_none()
    {
        return Err(MemoryStoreError::InvalidInput("conversation"));
    }
    validate_query_scope(&create.scope)
}

pub(crate) fn validate_message(message: &NewMessage) -> Result<(), MemoryStoreError> {
    if !message.message_id.is_v7()
        || !message.conversation_id.is_v7()
        || !message.branch_id.is_v7()
        || !valid_text(&message.content, MAX_RECORD_BYTES)
        || message.occurred_at_ms < 0
        || [
            message.parent_message_id,
            message.retry_of_message_id,
            message.edit_of_message_id,
        ]
        .into_iter()
        .flatten()
        .any(|identity| !identity.is_v7() || identity == message.message_id)
        || message.retry_of_message_id.is_some() && message.edit_of_message_id.is_some()
    {
        return Err(MemoryStoreError::InvalidInput("message"));
    }
    Ok(())
}

fn validate_disposition(disposition: &Disposition) -> Result<(), MemoryStoreError> {
    let no_plan = disposition.goal_id.is_none()
        && disposition.plan_id.is_none()
        && disposition.plan_revision.is_none();
    let complete_plan = disposition.goal_id.is_some()
        && disposition.plan_id.is_some()
        && disposition.plan_revision.is_some();
    let shape_is_valid = match disposition.kind {
        DispositionKind::AnswerOnly | DispositionKind::RetainLater => no_plan,
        DispositionKind::AmendActive | DispositionKind::ReplaceActive => complete_plan,
        DispositionKind::Control => no_plan || complete_plan,
    };
    if !disposition.disposition_id.is_v7()
        || !disposition.inbox_entry_id.is_v7()
        || disposition.occurred_at_ms < 0
        || !valid_text(&disposition.rationale, 8192)
        || disposition.plan_revision == Some(0)
        || disposition.goal_id.is_some_and(|value| !value.is_v7())
        || disposition.plan_id.is_some_and(|value| !value.is_v7())
        || !shape_is_valid
    {
        return Err(MemoryStoreError::InvalidInput("disposition"));
    }
    Ok(())
}

fn validate_memory_draft(draft: &MemoryDraft) -> Result<(), MemoryStoreError> {
    if !draft.memory_id.is_v7()
        || draft
            .expected_prior
            .is_some_and(|reference| !valid_memory_revision_ref(reference))
        || !valid_text(&draft.content, MAX_RECORD_BYTES)
        || !valid_text(&draft.provenance, 16 * 1024)
        || draft.sources.is_empty()
        || draft.sources.len() > MAX_SOURCES
        || !draft.retention.delete_when_all_sources_deleted
        || draft.created_at_ms < 0
        || draft.observed_at_ms < 0
        || draft.created_at_ms < draft.observed_at_ms
        || !valid_time_window(
            draft.valid_from_ms,
            draft.valid_until_ms,
            draft.retention.expires_at_ms,
        )
        || draft
            .supersedes
            .is_some_and(|reference| reference.memory_id == draft.memory_id)
        || draft
            .supersedes
            .is_some_and(|reference| !valid_memory_revision_ref(reference))
        || draft
            .corrects
            .is_some_and(|reference| !valid_memory_revision_ref(reference))
        || draft.authority == MemoryAuthority::OwnerCorrection
            && (draft
                .expected_prior
                .is_none_or(|reference| reference.memory_id != draft.memory_id)
                || draft.corrects != draft.expected_prior
                || draft.supersedes.is_some())
        || draft.authority != MemoryAuthority::OwnerCorrection
            && (draft.corrects.is_some() || draft.expected_prior.is_some())
        || draft.derivation.as_ref().is_some_and(|derivation| {
            draft.authority != MemoryAuthority::ModelProposal
                || derivation.occurred_at_ms != draft.created_at_ms
        })
    {
        return Err(MemoryStoreError::InvalidInput("memory draft"));
    }
    validate_record_scope(draft.scope_kind, &draft.scope, &draft.applicability)?;
    validate_sources(&draft.sources)?;
    validate_experience_memory_draft(draft)
        .map_err(|_| MemoryStoreError::InvalidInput("experience memory draft"))?;
    if let Some(derivation) = &draft.derivation {
        validate_derivation_spec(derivation)?;
    }
    Ok(())
}

fn validate_knowledge_draft(draft: &KnowledgeDraft) -> Result<(), MemoryStoreError> {
    if !draft.knowledge_id.is_v7()
        || !matches!(
            draft.kind,
            MemoryKind::Fact | MemoryKind::Procedure | MemoryKind::Hypothesis
        )
        || !valid_text(&draft.content, MAX_RECORD_BYTES)
        || !valid_text(&draft.provenance, 16 * 1024)
        || draft.sources.is_empty()
        || draft.sources.len() > MAX_SOURCES
        || !draft.retention.delete_when_all_sources_deleted
        || !draft.sources.iter().any(|source| {
            matches!(
                source.source_type,
                SourceType::WebSnapshot | SourceType::DocumentAttachment
            )
        })
        || draft.sources.iter().any(|source| {
            matches!(
                source.source_type,
                SourceType::OwnerMessage | SourceType::ModelProposal
            )
        })
        || draft.created_at_ms < 0
        || draft.observed_at_ms < 0
        || draft.created_at_ms < draft.observed_at_ms
        || !valid_time_window(
            draft.valid_from_ms,
            draft.valid_until_ms,
            draft.retention.expires_at_ms,
        )
        || draft
            .supersedes
            .is_some_and(|reference| reference.knowledge_id == draft.knowledge_id)
        || draft
            .corrects
            .is_some_and(|reference| reference.knowledge_id == draft.knowledge_id)
        || draft
            .supersedes
            .is_some_and(|reference| !valid_knowledge_revision_ref(reference))
        || draft
            .corrects
            .is_some_and(|reference| !valid_knowledge_revision_ref(reference))
        || draft.supersedes.is_some() && draft.corrects.is_some()
        || draft
            .derivation
            .as_ref()
            .is_some_and(|derivation| derivation.occurred_at_ms != draft.created_at_ms)
    {
        return Err(MemoryStoreError::InvalidInput("knowledge draft"));
    }
    validate_query_scope(&draft.scope)?;
    validate_claim_applicability(&draft.scope, &draft.applicability)?;
    validate_sources(&draft.sources)?;
    if let Some(derivation) = &draft.derivation {
        validate_derivation_spec(derivation)?;
    }
    Ok(())
}

fn valid_memory_revision_ref(reference: MemoryRevisionRef) -> bool {
    reference.memory_id.is_v7() && reference.version > 0
}

fn valid_knowledge_revision_ref(reference: KnowledgeRevisionRef) -> bool {
    reference.knowledge_id.is_v7() && reference.version > 0
}

fn validate_derivation_spec(derivation: &DerivationSpec) -> Result<(), MemoryStoreError> {
    if !derivation.derivation_id.is_v7()
        || derivation.parents.is_empty()
        || derivation.parents.len() > MAX_SOURCES
        || derivation.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("derivation"));
    }
    let mut parents = BTreeSet::new();
    for parent in &derivation.parents {
        let identity = match parent {
            DerivationParent::Memory(reference) if valid_memory_revision_ref(*reference) => (
                "memory",
                reference.memory_id.to_string(),
                reference.version,
                reference.integrity_sha256,
            ),
            DerivationParent::NewKnowledge(reference)
                if valid_knowledge_revision_ref(*reference) =>
            {
                (
                    "new_knowledge",
                    reference.knowledge_id.to_string(),
                    reference.version,
                    reference.integrity_sha256,
                )
            }
            _ => return Err(MemoryStoreError::InvalidInput("derivation parent")),
        };
        if !parents.insert(identity) {
            return Err(MemoryStoreError::InvalidInput(
                "duplicate derivation parent",
            ));
        }
    }
    Ok(())
}

fn validate_source(source: &RecordSource) -> Result<(), MemoryStoreError> {
    if !valid_text(&source.source_id, 1024) || !valid_text(&source.provenance, 16 * 1024) {
        return Err(MemoryStoreError::InvalidInput("record source"));
    }
    reject_secret(&source.source_id)?;
    reject_secret(&source.provenance)
}

fn validate_sources(sources: &[RecordSource]) -> Result<(), MemoryStoreError> {
    let mut identities = BTreeSet::new();
    for source in sources {
        validate_source(source)?;
        let identity = (
            encode_source_type(source.source_type),
            source.source_id.as_str(),
            source.source_sha256,
        );
        if !identities.insert(identity) {
            return Err(MemoryStoreError::InvalidInput("duplicate record source"));
        }
    }
    Ok(())
}

fn validate_record_scope(
    scope_kind: MemoryScope,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
) -> Result<(), MemoryStoreError> {
    validate_query_scope(scope)?;
    validate_claim_applicability(scope, applicability)?;
    let valid = match scope_kind {
        MemoryScope::OwnerGlobal => {
            scope.profile_id.is_none()
                && scope.project_id.is_none()
                && scope.conversation_id.is_none()
                && applicability == &ClaimApplicability::default()
        }
        MemoryScope::Profile => {
            scope.profile_id.is_some()
                && scope.project_id.is_none()
                && scope.conversation_id.is_none()
                && applicability == &ClaimApplicability::default()
        }
        MemoryScope::Project => {
            scope.profile_id.is_some()
                && scope.project_id.is_some()
                && scope.conversation_id.is_none()
                && applicability.task_id.is_none()
        }
        MemoryScope::Conversation => {
            scope.profile_id.is_some()
                && scope.conversation_id.is_some()
                && applicability.task_id.is_none()
        }
        MemoryScope::Task => {
            scope.profile_id.is_some()
                && scope.conversation_id.is_some()
                && applicability.task_id.is_some()
        }
    };
    if valid {
        Ok(())
    } else {
        Err(MemoryStoreError::InvalidInput("memory scope"))
    }
}

fn validate_claim_applicability(
    scope: &ContextScope,
    applicability: &ClaimApplicability,
) -> Result<(), MemoryStoreError> {
    let workspace_revision_is_valid = applicability
        .workspace_revision
        .as_deref()
        .is_none_or(|value| valid_text(value, 1024));
    if applicability.task_id.is_some_and(|value| !value.is_v7())
        || applicability.branch_id.is_some_and(|value| !value.is_v7())
        || !workspace_revision_is_valid
        || applicability.task_id.is_some() && scope.conversation_id.is_none()
        || (applicability.branch_id.is_some() || applicability.workspace_revision.is_some())
            && scope.project_id.is_none()
            && !(scope.profile_id.is_some() && scope.conversation_id.is_some())
    {
        return Err(MemoryStoreError::InvalidInput("claim applicability"));
    }
    if let Some(workspace_revision) = &applicability.workspace_revision {
        reject_secret(workspace_revision)?;
    }
    Ok(())
}

fn validate_query_scope(scope: &ContextScope) -> Result<(), MemoryStoreError> {
    if !scope.owner_id.is_v7()
        || scope.profile_id.is_some_and(|value| !value.is_v7())
        || scope.project_id.is_some_and(|value| !value.is_v7())
        || scope.conversation_id.is_some_and(|value| !value.is_v7())
        || scope.project_id.is_some() && scope.profile_id.is_none()
        || scope.conversation_id.is_some() && scope.profile_id.is_none()
    {
        return Err(MemoryStoreError::InvalidInput("context scope"));
    }
    Ok(())
}

fn validate_query(query: &RetrievalQuery) -> Result<(), MemoryStoreError> {
    validate_query_scope(&query.scope)?;
    validate_claim_applicability(&query.scope, &query.applicability)?;
    if !valid_text(&query.text, 16 * 1024)
        || query.limit == 0
        || query.limit > MAX_RETRIEVAL_LIMIT
        || query.applicable_at_ms < 0
        || !(query.include_memory || query.include_new_knowledge)
    {
        return Err(MemoryStoreError::InvalidInput("retrieval query"));
    }
    Ok(())
}

fn validate_retrieval_audit_request(
    request: &RetrievalAuditRequest,
) -> Result<(), MemoryStoreError> {
    if !request.audit_id.is_v7()
        || request.occurred_at_ms < 0
        || request.queries.is_empty()
        || request.queries.len() > MAX_RETRIEVAL_ANGLES
        || request.fusion_policy.maximum_hits == 0
        || request.fusion_policy.maximum_hits > MAX_RETRIEVAL_LIMIT
        || request.fusion_policy.maximum_per_exact_source_id == Some(0)
    {
        return Err(MemoryStoreError::InvalidInput("retrieval audit request"));
    }
    let first = request
        .queries
        .first()
        .ok_or(MemoryStoreError::InvalidInput("retrieval audit request"))?;
    let mut query_hashes = BTreeSet::new();
    for query in &request.queries {
        validate_query(query)?;
        if query.scope != first.scope
            || query.applicability != first.applicability
            || query.applicable_at_ms != first.applicable_at_ms
            || query.include_memory != first.include_memory
            || query.include_new_knowledge != first.include_new_knowledge
            || !query_hashes.insert(Sha256Digest::hash(query.text.as_bytes()))
        {
            return Err(MemoryStoreError::InvalidInput("retrieval audit angles"));
        }
    }
    Ok(())
}

fn validate_exact_retrieval(
    identity_is_valid: bool,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
    applicable_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    validate_query_scope(scope)?;
    validate_claim_applicability(scope, applicability)?;
    if !identity_is_valid || applicable_at_ms < 0 {
        return Err(MemoryStoreError::InvalidInput("exact retrieval"));
    }
    Ok(())
}

fn memory_is_applicable(record: &MemoryRecord, applicable_at_ms: i64) -> bool {
    time_is_applicable(
        record.valid_from_ms,
        record.valid_until_ms,
        record.retention.expires_at_ms,
        applicable_at_ms,
    )
}

fn knowledge_is_applicable(record: &KnowledgeRecord, applicable_at_ms: i64) -> bool {
    time_is_applicable(
        record.valid_from_ms,
        record.valid_until_ms,
        record.retention.expires_at_ms,
        applicable_at_ms,
    )
}

fn time_is_applicable(
    valid_from_ms: Option<i64>,
    valid_until_ms: Option<i64>,
    expires_at_ms: Option<i64>,
    applicable_at_ms: i64,
) -> bool {
    valid_from_ms.is_none_or(|value| value <= applicable_at_ms)
        && valid_until_ms.is_none_or(|value| value > applicable_at_ms)
        && expires_at_ms.is_none_or(|value| value > applicable_at_ms)
}

fn validate_capsule(draft: &CapsuleDraft) -> Result<(), MemoryStoreError> {
    validate_query_scope(&draft.scope)?;
    let state = &draft.task_state;
    let bounded_vec = |values: &[String]| {
        values.len() <= 4096 && values.iter().all(|value| valid_text(value, 16 * 1024))
    };
    if !draft.capsule_id.is_v7()
        || !draft.conversation_id.is_v7()
        || draft.scope.conversation_id != Some(draft.conversation_id)
        || !state.task_id.is_v7()
        || !state.goal_id.is_v7()
        || !state.active_plan_id.is_v7()
        || state.plan_revision == 0
        || !valid_text(&state.immutable_goal, 256 * 1024)
        || !valid_text(&state.workspace_revision, 1024)
        || draft
            .expected_previous_workspace_revision
            .as_ref()
            .is_some_and(|value| !valid_text(value, 1024))
        || draft.created_at_ms < 0
        || !bounded_vec(&state.accepted_steps)
        || !bounded_vec(&state.pending_steps)
        || state.important_files.len() > 4096
        || state.important_files.iter().any(|file| {
            !valid_relative_path(&file.relative_path)
                || !valid_text(&file.workspace_revision, 1024)
                || file.workspace_revision != state.workspace_revision
        })
        || state.evidence.len() > 4096
        || state
            .evidence
            .iter()
            .any(|reference| !valid_text(&reference.evidence_id, 1024))
        || !bounded_vec(&state.failed_checks)
        || !bounded_vec(&state.unresolved_actions)
        || !bounded_vec(&state.open_drafts)
        || !bounded_vec(&state.background_processes)
        || state.remaining_budgets.len() > 256
        || state
            .remaining_budgets
            .keys()
            .any(|key| !valid_text(key, 256))
    {
        return Err(MemoryStoreError::InvalidInput("continuation capsule"));
    }
    let unique_file_paths = state
        .important_files
        .iter()
        .map(|file| file.relative_path.as_str())
        .collect::<BTreeSet<_>>();
    let unique_evidence_ids = state
        .evidence
        .iter()
        .map(|reference| reference.evidence_id.as_str())
        .collect::<BTreeSet<_>>();
    if unique_file_paths.len() != state.important_files.len()
        || unique_evidence_ids.len() != state.evidence.len()
    {
        return Err(MemoryStoreError::InvalidInput(
            "capsule duplicate reference",
        ));
    }
    Ok(())
}

fn verify_capsule_evidence(
    state: &ActiveTaskState,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    for reference in &state.evidence {
        let receipt = evidence.verify(reference.sha256)?;
        if receipt.bytes != reference.bytes {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn verify_capsule_projection(
    connection: &Connection,
    record: &CapsuleHead,
) -> Result<(), MemoryStoreError> {
    let stored: StoredCapsuleProjection = connection
        .query_row(
            "SELECT task_id, version, owner_id, profile_id, project_id,
                    conversation_id, previous_capsule_id, workspace_revision,
                    created_at_ms, record_json, integrity_sha256
             FROM capsules WHERE capsule_id = ?1",
            [record.capsule_id.to_string()],
            |row| {
                Ok(StoredCapsuleProjection {
                    task_id: row.get(0)?,
                    version: row.get(1)?,
                    owner_id: row.get(2)?,
                    profile_id: row.get(3)?,
                    project_id: row.get(4)?,
                    conversation_id: row.get(5)?,
                    previous_capsule_id: row.get(6)?,
                    workspace_revision: row.get(7)?,
                    created_at_ms: row.get(8)?,
                    record_json: row.get(9)?,
                    integrity_sha256: row.get(10)?,
                })
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let digest = decode_digest(&stored.integrity_sha256)?;
    if stored.task_id != record.task_state.task_id.to_string()
        || stored.version != u64_to_i64(record.version)?
        || stored.owner_id != record.scope.owner_id.to_string()
        || stored.profile_id != record.scope.profile_id.map(|value| value.to_string())
        || stored.project_id != record.scope.project_id.map(|value| value.to_string())
        || stored.conversation_id != record.conversation_id.to_string()
        || stored.previous_capsule_id != record.previous_capsule.map(|value| value.to_string())
        || stored.workspace_revision != record.task_state.workspace_revision
        || stored.created_at_ms != record.created_at_ms
        || stored.record_json != checked_json(record)?
        || digest != record.integrity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

struct StoredCapsuleProjection {
    task_id: String,
    version: i64,
    owner_id: String,
    profile_id: Option<String>,
    project_id: Option<String>,
    conversation_id: String,
    previous_capsule_id: Option<String>,
    workspace_revision: String,
    created_at_ms: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

fn valid_time_window(
    valid_from_ms: Option<i64>,
    valid_until_ms: Option<i64>,
    expires_at_ms: Option<i64>,
) -> bool {
    valid_from_ms.is_none_or(|value| value >= 0)
        && valid_until_ms.is_none_or(|value| value >= 0)
        && expires_at_ms.is_none_or(|value| value >= 0)
        && match (valid_from_ms, valid_until_ms) {
            (Some(from), Some(until)) => from < until,
            _ => true,
        }
}

fn valid_text(value: &str, maximum_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= maximum_bytes && !value.as_bytes().contains(&0)
}

fn valid_relative_path(value: &str) -> bool {
    valid_text(value, 4096)
        && !value.contains('\\')
        && !Path::new(value).is_absolute()
        && Path::new(value)
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
}

fn reject_secret(value: &str) -> Result<(), MemoryStoreError> {
    match assess_secret_risk(value) {
        crate::SecretAssessment::Clean => Ok(()),
        crate::SecretAssessment::LikelySecret(category) => {
            Err(MemoryStoreError::SuspectedSecret { category })
        }
    }
}

fn next_version(
    prior: Option<(u64, MemoryState)>,
    expected_prior_version: Option<u64>,
) -> Result<u64, MemoryStoreError> {
    match (prior, expected_prior_version) {
        (None, None) => Ok(1),
        (Some((actual, _)), Some(expected)) if actual == expected => actual
            .checked_add(1)
            .ok_or(MemoryStoreError::InvalidInput("record version")),
        _ => Err(MemoryStoreError::StaleRevision),
    }
}

fn valid_state_transition(from: MemoryState, to: MemoryState) -> bool {
    if from == to || from.lifecycle != MemoryLifecycle::Current {
        return false;
    }
    match to.lifecycle {
        MemoryLifecycle::Current => {
            let promote_candidate = from.admission == MemoryAdmission::Candidate
                && matches!(
                    from.verification,
                    MemoryVerification::Hypothesis
                        | MemoryVerification::Unverified
                        | MemoryVerification::Disputed
                )
                && to.admission == MemoryAdmission::Recallable
                && matches!(
                    to.verification,
                    MemoryVerification::Unverified
                        | MemoryVerification::Verified
                        | MemoryVerification::OwnerApproved
                );
            let strengthen_recallable = from.admission == MemoryAdmission::Recallable
                && matches!(
                    from.verification,
                    MemoryVerification::Unverified | MemoryVerification::Verified
                )
                && to.admission == MemoryAdmission::Recallable
                && matches!(
                    to.verification,
                    MemoryVerification::Verified | MemoryVerification::OwnerApproved
                );
            let dispute_current = from.verification != MemoryVerification::Disputed
                && to.admission == MemoryAdmission::Candidate
                && to.verification == MemoryVerification::Disputed;
            promote_candidate || strengthen_recallable || dispute_current
        }
        MemoryLifecycle::Superseded
        | MemoryLifecycle::Rejected
        | MemoryLifecycle::Expired
        | MemoryLifecycle::Deleted => {
            to.admission == MemoryAdmission::Candidate && to.verification == from.verification
        }
    }
}

fn transition_head_state(
    transaction: &Transaction<'_>,
    domain: &str,
    stable_id: &str,
    version: u64,
    from: MemoryState,
    to: MemoryState,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    if !valid_state_transition(from, to) {
        return Err(MemoryStoreError::InvalidInput("record state transition"));
    }
    let sql = match domain {
        "memory" => {
            "UPDATE memory_heads
             SET admission = ?6, verification = ?7, lifecycle = ?8,
                 updated_at_ms = ?9
             WHERE memory_id = ?1 AND current_version = ?2
               AND admission = ?3 AND verification = ?4 AND lifecycle = ?5"
        }
        "knowledge" => {
            "UPDATE knowledge_heads
             SET admission = ?6, verification = ?7, lifecycle = ?8,
                 updated_at_ms = ?9
             WHERE knowledge_id = ?1 AND current_version = ?2
               AND admission = ?3 AND verification = ?4 AND lifecycle = ?5"
        }
        _ => return Err(MemoryStoreError::InvalidInput("state domain")),
    };
    let changed = transaction.execute(
        sql,
        params![
            stable_id,
            u64_to_i64(version)?,
            encode_admission(from.admission),
            encode_verification(from.verification),
            encode_lifecycle(from.lifecycle),
            encode_admission(to.admission),
            encode_verification(to.verification),
            encode_lifecycle(to.lifecycle),
            occurred_at_ms
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn digest_memory_record(record: &MemoryRecord) -> Result<Sha256Digest, MemoryStoreError> {
    let identity = (
        record.memory_id,
        record.version,
        record.scope_kind,
        &record.scope,
        &record.applicability,
        record.kind,
        &record.content,
        &record.sources,
        &record.provenance,
        record.authority,
        record.state,
    );
    let lifecycle = (
        record.created_at_ms,
        record.observed_at_ms,
        record.valid_from_ms,
        record.valid_until_ms,
        &record.retention,
        record.supersedes,
        record.corrects,
    );
    match &record.derivation {
        Some(derivation) => {
            digest_json(&("memory-record-derived-v1", identity, lifecycle, derivation))
        }
        None => digest_json(&(identity, lifecycle)),
    }
}

fn digest_branch_record(record: &BranchRecord) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        record.branch_id,
        record.conversation_id,
        record.parent_branch_id,
        record.forked_from_message_id,
        record.created_at_ms,
    ))
}

fn digest_external_context_exposure(
    record: &ExternalContextExposure,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "external-context-exposure-v1",
        record.exposure_id,
        record.authorizing_owner_id,
        record.conversation_id,
        record.branch_id,
        record.context_kind,
        &record.source_id,
        record.source_sha256,
        record.observed_at_ms,
        record.recorded_at_ms,
        record.prior_curation_event_seq,
    ))
}

pub(crate) fn digest_inbox_entry(record: &InboxEntry) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        record.inbox_entry_id,
        record.source_message_id,
        record.conversation_id,
        record.branch_id,
        record.enqueued_at_ms,
    ))
}

fn digest_knowledge_record(record: &KnowledgeRecord) -> Result<Sha256Digest, MemoryStoreError> {
    let identity = (
        record.knowledge_id,
        record.version,
        &record.scope,
        &record.applicability,
        record.kind,
        &record.content,
        &record.sources,
        &record.provenance,
        record.authority,
        record.state,
    );
    let lifecycle = (
        record.created_at_ms,
        record.observed_at_ms,
        record.valid_from_ms,
        record.valid_until_ms,
        &record.retention,
        record.supersedes,
        record.corrects,
    );
    match &record.derivation {
        Some(derivation) => digest_json(&(
            "knowledge-record-derived-v1",
            identity,
            lifecycle,
            derivation,
        )),
        None => digest_json(&(identity, lifecycle)),
    }
}

fn digest_source_deletion_receipt(
    receipt: &SourceDeletionReceipt,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        receipt.operation_id,
        receipt.authorizing_owner_id,
        receipt.source_type,
        &receipt.source_id,
        receipt.source_sha256,
        receipt.occurred_at_ms,
        receipt.memory_rewritten,
        receipt.memory_deleted,
        receipt.knowledge_rewritten,
        receipt.knowledge_deleted,
    ))
}

fn digest_retrieval_candidate_set(
    angles: &[RetrievalAngleAudit],
    selections: &[RetrievalSelection],
    exclusions: &[RetrievalExclusion],
) -> Result<Sha256Digest, MemoryStoreError> {
    let mut candidates = selections
        .iter()
        .map(|selection| &selection.candidate)
        .chain(exclusions.iter().map(|exclusion| &exclusion.candidate))
        .collect::<Vec<_>>();
    candidates.sort_by_key(|candidate| (candidate.query_ordinal, candidate.query_rank));
    validate_retrieval_candidate_refs(angles, &candidates)?;
    digest_json(&("local-ai-retrieval-candidate-set-v1", angles, candidates))
}

fn validate_retrieval_candidate_refs(
    angles: &[RetrievalAngleAudit],
    candidates: &[&RetrievalCandidateRef],
) -> Result<(), MemoryStoreError> {
    let expected_count = angles.iter().try_fold(0_usize, |count, angle| {
        count
            .checked_add(
                usize::try_from(angle.candidate_count)
                    .map_err(|_| MemoryStoreError::IntegrityMismatch)?,
            )
            .ok_or(MemoryStoreError::IntegrityMismatch)
    })?;
    if candidates.len() != expected_count {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let mut positions = BTreeSet::new();
    for candidate in candidates {
        let angle = angles
            .get(
                usize::try_from(candidate.query_ordinal)
                    .map_err(|_| MemoryStoreError::IntegrityMismatch)?,
            )
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let mut sources = BTreeSet::new();
        if candidate.query_rank >= angle.candidate_count
            || candidate.stable_id.is_empty()
            || candidate.stable_id.len() > 128
            || candidate.version == 0
            || candidate.source_handles.is_empty()
            || candidate.source_handles.len() > MAX_SOURCES
            || !positions.insert((candidate.query_ordinal, candidate.query_rank))
            || candidate.source_handles.iter().any(|source| {
                !valid_text(&source.source_id, 4096)
                    || !sources.insert((
                        encode_source_type(source.source_type),
                        source.source_id.clone(),
                        source.source_sha256,
                    ))
            })
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn digest_retrieval_audit(audit: &RetrievalAudit) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "local-ai-retrieval-audit-v1",
        audit.audit_id,
        &audit.scope,
        &audit.applicability,
        audit.applicable_at_ms,
        audit.include_memory,
        audit.include_new_knowledge,
        &audit.angles,
        audit.fusion_policy,
        &audit.selections,
        &audit.exclusions,
        audit.candidate_set_sha256,
        audit.occurred_at_ms,
    ))
}

fn digest_capsule_record(record: &CapsuleHead) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        record.capsule_id,
        record.version,
        &record.scope,
        record.conversation_id,
        &record.task_state,
        record.previous_capsule,
        record.created_at_ms,
    ))
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, MemoryStoreError> {
    let json = checked_json(value)?;
    Ok(Sha256Digest::hash(json.as_bytes()))
}

fn checked_json(value: &impl Serialize) -> Result<String, MemoryStoreError> {
    let json = serde_json::to_string(value)?;
    if json.len() > MAX_SERIALIZED_RECORD_BYTES {
        return Err(MemoryStoreError::InvalidInput("serialized record size"));
    }
    Ok(json)
}

fn checked_compaction_json(value: &impl Serialize) -> Result<String, MemoryStoreError> {
    let json = serde_json::to_string(value)?;
    if json.len() > MAX_SERIALIZED_RECORD_BYTES {
        return Err(MemoryStoreError::CompactionRecordCapacityExceeded {
            actual_bytes: json.len(),
            maximum_bytes: MAX_SERIALIZED_RECORD_BYTES,
        });
    }
    Ok(json)
}

fn digest_compaction_json(value: &impl Serialize) -> Result<Sha256Digest, MemoryStoreError> {
    Ok(Sha256Digest::hash(
        checked_compaction_json(value)?.as_bytes(),
    ))
}

fn verify_message(record: &MessageRecord) -> Result<(), MemoryStoreError> {
    let draft = NewMessage {
        message_id: record.message_id,
        conversation_id: record.conversation_id,
        branch_id: record.branch_id,
        role: record.role,
        content: record.content.clone(),
        occurred_at_ms: record.occurred_at_ms,
        parent_message_id: record.parent_message_id,
        retry_of_message_id: record.retry_of_message_id,
        edit_of_message_id: record.edit_of_message_id,
    };
    if digest_json(&draft)? == record.integrity_sha256 {
        Ok(())
    } else {
        Err(MemoryStoreError::IntegrityMismatch)
    }
}

fn collect_text_rows(connection: &Connection, sql: &str) -> Result<Vec<String>, MemoryStoreError> {
    let mut statement = connection.prepare(sql)?;
    statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn collect_text_rows_with_identity(
    connection: &Connection,
    sql: &str,
    identity: &str,
) -> Result<Vec<String>, MemoryStoreError> {
    let mut statement = connection.prepare(sql)?;
    statement
        .query_map([identity], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn collect_pairs(
    connection: &Connection,
    sql: &str,
) -> Result<Vec<(String, Vec<u8>)>, MemoryStoreError> {
    let mut statement = connection.prepare(sql)?;
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn collect_version_ids(
    connection: &Connection,
    sql: &str,
) -> Result<Vec<(String, u64)>, MemoryStoreError> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map([], |row| {
        Ok((row.get(0)?, i64_to_u64(row.get(1)?, "record version")?))
    })?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn collect_messages(connection: &Connection) -> Result<Vec<MessageRecord>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT seq, message_id, conversation_id, branch_id, role, content,
                occurred_at_ms, parent_message_id, retry_of_message_id,
                edit_of_message_id, integrity_sha256
         FROM messages ORDER BY seq",
    )?;
    statement
        .query_map([], message_from_row)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn audit_branches(connection: &Connection) -> Result<usize, MemoryStoreError> {
    let rows = collect_pairs(
        connection,
        "SELECT record_json, integrity_sha256 FROM branches ORDER BY branch_id",
    )?;
    for (record_json, digest) in &rows {
        let record = decode_branch_record(record_json, digest)?;
        let loaded = load_branch_record(connection, record.branch_id)?;
        if loaded != record {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(rows.len())
}

fn audit_compactions(
    connection: &Connection,
) -> Result<(usize, usize, usize, usize), MemoryStoreError> {
    let ids = collect_text_rows(
        connection,
        "SELECT compaction_id FROM compaction_revisions ORDER BY compaction_id",
    )?;
    for id in &ids {
        let record = load_compaction_revision(connection, parse_compaction_id(id)?)?;
        verify_compaction_publication_event(connection, &record)?;
    }
    let head_rows = collect_text_rows(
        connection,
        "SELECT json_array(branch_id, compaction_id, version, through_seq, updated_at_ms)
         FROM compaction_heads ORDER BY branch_id",
    )?;
    for row in &head_rows {
        let fields: (String, String, u64, u64, i64) = serde_json::from_str(row)?;
        let record = load_compaction_revision(connection, parse_compaction_id(&fields.1)?)?;
        if record.branch_id.to_string() != fields.0
            || record.version != fields.2
            || record.through_seq != fields.3
            || record.created_at_ms != fields.4
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let newer: bool = connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM compaction_revisions
                WHERE branch_id = ?1 AND version > ?2
             )",
            params![fields.0, u64_to_i64(fields.2)?],
            |query_row| query_row.get(0),
        )?;
        if newer {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    let block_count = count_rows(connection, "compaction_blocks")?;
    let event_count = count_rows(connection, "compaction_events")?;
    if block_count
        != ids.iter().try_fold(0_usize, |count, id| {
            let blocks = count_for_id(
                connection,
                "SELECT COUNT(*) FROM compaction_blocks WHERE compaction_id = ?1",
                id,
            )?;
            count
                .checked_add(blocks)
                .ok_or(MemoryStoreError::IntegrityMismatch)
        })?
        || event_count != ids.len()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok((ids.len(), block_count, head_rows.len(), event_count))
}

fn verify_compaction_publication_event(
    connection: &Connection,
    record: &CompactionRevision,
) -> Result<(), MemoryStoreError> {
    let events = {
        let mut statement = connection.prepare(
            "SELECT event_id, branch_id, version, event_kind,
                    occurred_at_ms, payload_json
             FROM compaction_events WHERE compaction_id = ?1 ORDER BY event_seq",
        )?;
        statement
            .query_map([record.compaction_id.to_string()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
    };
    let [event] = events.as_slice() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let event_id = parse_event_id(&event.0)?;
    let payload: CompactionEventPayload = serde_json::from_str(&event.5)?;
    if !event_id.is_v7()
        || event.1 != record.branch_id.to_string()
        || event.2 != u64_to_i64(record.version)?
        || event.3 != "published"
        || event.4 != record.created_at_ms
        || payload.revision != compaction_revision_ref(record)
        || payload.source_set_sha256 != record.source_set_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn audit_working_context_artifacts(
    connection: &Connection,
    evidence: &EvidenceStore,
) -> Result<(usize, usize, usize), MemoryStoreError> {
    let ids = collect_text_rows(
        connection,
        "SELECT artifact_id FROM working_context_artifacts ORDER BY artifact_id",
    )?;
    for id in &ids {
        let record =
            load_working_context_artifact(connection, parse_working_context_artifact_id(id)?)?;
        validate_query_scope(&record.scope)?;
        validate_claim_applicability(&record.scope, &record.applicability)?;
        verify_working_context_sources(
            connection,
            &record.scope,
            &record.applicability,
            &record.sources,
            evidence,
        )?;
        read_working_context_content(&record, evidence)?;
    }
    let source_count = count_rows(connection, "working_context_artifact_sources")?;
    let event_count = count_rows(connection, "working_context_artifact_events")?;
    if source_count
        != ids.iter().try_fold(0_usize, |count, id| {
            let sources = count_for_id(
                connection,
                "SELECT COUNT(*) FROM working_context_artifact_sources WHERE artifact_id = ?1",
                id,
            )?;
            count
                .checked_add(sources)
                .ok_or(MemoryStoreError::IntegrityMismatch)
        })?
        || event_count < ids.len()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok((ids.len(), source_count, event_count))
}

fn count_rows(connection: &Connection, table: &'static str) -> Result<usize, MemoryStoreError> {
    let sql = match table {
        "compaction_blocks" => "SELECT COUNT(*) FROM compaction_blocks",
        "compaction_events" => "SELECT COUNT(*) FROM compaction_events",
        "working_context_artifact_sources" => {
            "SELECT COUNT(*) FROM working_context_artifact_sources"
        }
        "working_context_artifact_events" => "SELECT COUNT(*) FROM working_context_artifact_events",
        _ => return Err(MemoryStoreError::InvalidInput("integrity count table")),
    };
    let count: i64 = connection.query_row(sql, [], |row| row.get(0))?;
    usize::try_from(count).map_err(|_| MemoryStoreError::InvalidStoredValue("integrity count"))
}

fn load_branch_record(
    connection: &Connection,
    branch_id: BranchId,
) -> Result<BranchRecord, MemoryStoreError> {
    let (record_json, digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM branches WHERE branch_id = ?1",
            [branch_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record = decode_branch_record(&record_json, &digest)?;
    if record.branch_id != branch_id {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_branch_projection(connection, &record)?;
    Ok(record)
}

fn decode_branch_record(
    record_json: &str,
    stored_digest: &[u8],
) -> Result<BranchRecord, MemoryStoreError> {
    let record: BranchRecord = serde_json::from_str(record_json)?;
    let stored_digest = decode_digest(stored_digest)?;
    if !record.branch_id.is_v7()
        || !record.conversation_id.is_v7()
        || record
            .parent_branch_id
            .is_some_and(|identity| !identity.is_v7() || identity == record.branch_id)
        || record
            .forked_from_message_id
            .is_some_and(|identity| !identity.is_v7())
        || record.parent_branch_id.is_some() != record.forked_from_message_id.is_some()
        || record.created_at_ms < 0
        || record.integrity_sha256 != stored_digest
        || digest_branch_record(&record)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn verify_branch_projection(
    connection: &Connection,
    record: &BranchRecord,
) -> Result<(), MemoryStoreError> {
    let stored: (String, Option<String>, Option<String>, i64, String, Vec<u8>) = connection
        .query_row(
            "SELECT conversation_id, parent_branch_id, forked_from_message_id,
                    created_at_ms, record_json, integrity_sha256
             FROM branches WHERE branch_id = ?1",
            [record.branch_id.to_string()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    if stored.0 != record.conversation_id.to_string()
        || stored.1 != record.parent_branch_id.map(|value| value.to_string())
        || stored.2 != record.forked_from_message_id.map(|value| value.to_string())
        || stored.3 != record.created_at_ms
        || stored.4 != checked_json(record)?
        || decode_digest(&stored.5)? != record.integrity_sha256
        || !branch_lineage_exists(connection, record)?
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn branch_lineage_exists(
    connection: &Connection,
    record: &BranchRecord,
) -> Result<bool, MemoryStoreError> {
    match (record.parent_branch_id, record.forked_from_message_id) {
        (None, None) => connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM conversations
                    WHERE conversation_id = ?1 AND initial_branch_id = ?2
                 )",
                params![
                    record.conversation_id.to_string(),
                    record.branch_id.to_string()
                ],
                |row| row.get(0),
            )
            .map_err(MemoryStoreError::from),
        (Some(parent), Some(message)) => connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM branches b JOIN messages m ON m.branch_id = b.branch_id
                    WHERE b.branch_id = ?1 AND b.conversation_id = ?2
                      AND m.message_id = ?3 AND m.conversation_id = ?2
                 )",
                params![
                    parent.to_string(),
                    record.conversation_id.to_string(),
                    message.to_string()
                ],
                |row| row.get(0),
            )
            .map_err(MemoryStoreError::from),
        _ => Ok(false),
    }
}

fn audit_memory_controls(connection: &Connection) -> Result<(usize, usize), MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT control_key, owner_id, profile_id
         FROM memory_controls ORDER BY control_key",
    )?;
    let control_rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    let mut controls = BTreeMap::new();
    for (key, owner_text, profile_text) in control_rows {
        let owner_id = parse_owner_id(&owner_text)?;
        let profile_id = profile_text.as_deref().map(parse_profile_id).transpose()?;
        let record = load_memory_controls(connection, owner_id, profile_id)?;
        if memory_control_key(owner_id, profile_id)? != key
            || controls.insert(key, record).is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }

    let mut event_statement = connection.prepare(
        "SELECT event_id, control_key, version, event_kind,
                occurred_at_ms, payload_json
         FROM memory_control_events ORDER BY event_seq",
    )?;
    let event_rows = event_statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(event_statement);
    let event_count = event_rows.len();
    let mut grouped = BTreeMap::<String, Vec<(u64, String, i64, MemoryControls)>>::new();
    for (event_text, key, version, kind, occurred_at_ms, payload_json) in event_rows {
        parse_event_id(&event_text)?;
        let version = u64::try_from(version)
            .map_err(|_| MemoryStoreError::InvalidStoredValue("memory control event version"))?;
        let record: MemoryControls = serde_json::from_str(&payload_json)?;
        if memory_control_key(record.owner_id, record.profile_id)? != key
            || record.version != version
            || record.updated_at_ms != occurred_at_ms
            || record.integrity_sha256 != digest_memory_controls(&record)?
            || !matches!(kind.as_str(), "created" | "updated")
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        grouped
            .entry(key)
            .or_default()
            .push((version, kind, occurred_at_ms, record));
    }

    for (key, current) in &controls {
        let events = grouped
            .remove(key)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let mut previous_time = None;
        for (index, (version, kind, occurred_at_ms, record)) in events.iter().enumerate() {
            let expected_version = u64::try_from(index)
                .map_err(|_| MemoryStoreError::InvalidStoredValue("memory control event index"))?
                .checked_add(1)
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            let expected_kind = if index == 0 { "created" } else { "updated" };
            if *version != expected_version
                || kind != expected_kind
                || record.owner_id != current.owner_id
                || record.profile_id != current.profile_id
                || previous_time.is_some_and(|time| *occurred_at_ms < time)
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            previous_time = Some(*occurred_at_ms);
        }
        if events.last().map(|event| &event.3) != Some(current) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    if !grouped.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok((controls.len(), event_count))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageQuotaEventPayload {
    integrity_sha256: Sha256Digest,
    limit_bytes: u64,
    version: u64,
}

fn audit_storage_quotas(connection: &Connection) -> Result<(usize, usize), MemoryStoreError> {
    let owner_rows = collect_text_rows(
        connection,
        "SELECT owner_id FROM memory_storage_quotas ORDER BY owner_id",
    )?;
    let mut quotas = BTreeMap::new();
    for owner_text in owner_rows {
        let owner_id = parse_owner_id(&owner_text)?;
        let quota = load_storage_quota(connection, owner_id)?;
        if quotas.insert(owner_text, quota).is_some() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }

    let mut statement = connection.prepare(
        "SELECT event_id, owner_id, version, event_kind, occurred_at_ms, payload_json
         FROM memory_storage_quota_events ORDER BY event_seq",
    )?;
    let event_rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    let event_count = event_rows.len();
    let mut grouped = BTreeMap::<String, Vec<(String, MemoryStorageQuota)>>::new();
    for (event_text, owner_text, version, kind, occurred_at_ms, payload_json) in event_rows {
        parse_event_id(&event_text)?;
        let owner_id = parse_owner_id(&owner_text)?;
        let version = i64_to_u64(version, "storage quota event version")?;
        let payload: StorageQuotaEventPayload = serde_json::from_str(&payload_json)?;
        let snapshot = MemoryStorageQuota {
            owner_id,
            version,
            limit_bytes: payload.limit_bytes,
            updated_at_ms: occurred_at_ms,
            integrity_sha256: payload.integrity_sha256,
        };
        if payload.version != version
            || !matches!(kind.as_str(), "created" | "updated")
            || validate_storage_quota_limit(snapshot.limit_bytes).is_err()
            || digest_storage_quota(&snapshot)? != snapshot.integrity_sha256
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        grouped
            .entry(owner_text)
            .or_default()
            .push((kind, snapshot));
    }

    for (owner_text, current) in &quotas {
        let events = grouped
            .remove(owner_text)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let mut previous_time = None;
        for (index, (kind, snapshot)) in events.iter().enumerate() {
            let expected_version = u64::try_from(index)
                .map_err(|_| MemoryStoreError::InvalidStoredValue("storage quota event index"))?
                .checked_add(1)
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            let expected_kind = if index == 0 { "created" } else { "updated" };
            if snapshot.owner_id != current.owner_id
                || snapshot.version != expected_version
                || kind != expected_kind
                || previous_time.is_some_and(|time| snapshot.updated_at_ms < time)
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            previous_time = Some(snapshot.updated_at_ms);
        }
        if events.last().map(|event| &event.1) != Some(current) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    if !grouped.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok((quotas.len(), event_count))
}

fn audit_curation(connection: &Connection) -> Result<(usize, usize), MemoryStoreError> {
    let (state_count, mut active_leases) = audit_curation_states(connection)?;
    let (event_count, event_groups) = audit_curation_events(connection)?;
    audit_curation_event_groups(&mut active_leases, &event_groups)?;
    Ok((state_count, event_count))
}

fn audit_memory_topics(connection: &Connection) -> Result<(usize, usize, usize), MemoryStoreError> {
    let topic_ids = collect_text_rows(
        connection,
        "SELECT topic_id FROM memory_topics ORDER BY topic_id",
    )?;
    let mut topics = BTreeMap::new();
    for topic_text in &topic_ids {
        let topic = load_memory_topic(connection, parse_memory_topic_id(topic_text)?)?;
        topics.insert(topic_text.clone(), topic);
    }
    let observations = audit_topic_observations(connection)?;
    let mut grouped = BTreeMap::<String, Vec<&TopicObservationRecord>>::new();
    for observation in &observations {
        grouped
            .entry(observation.topic_id.to_string())
            .or_default()
            .push(observation);
    }
    for (topic_id, topic) in &topics {
        let records = grouped
            .remove(topic_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let independent = records
            .iter()
            .map(|record| record.conversation_id.to_string())
            .collect::<BTreeSet<_>>()
            .len();
        let first_observation = records
            .iter()
            .map(|record| record.observed_at_ms)
            .min()
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let last_observation = records
            .iter()
            .map(|record| record.observed_at_ms)
            .max()
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let explicit_owner = topic_has_control_source(connection, &records)?;
        if u64::try_from(records.len()).ok() != Some(topic.recurrence_count)
            || u64::try_from(independent).ok() != Some(topic.independent_conversation_count)
            || first_observation != topic.created_at_ms
            || last_observation != topic.last_reinforced_at_ms
            || explicit_owner != topic.explicit_owner
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    if !grouped.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let review_events = audit_topic_review_events(connection)?;
    Ok((topics.len(), observations.len(), review_events))
}

fn topic_has_control_source(
    connection: &Connection,
    observations: &[&TopicObservationRecord],
) -> Result<bool, MemoryStoreError> {
    for observation in observations {
        for source in &observation.sources {
            if message_disposition_kind(connection, parse_message_id(&source.source_id)?)?
                == "control"
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn audit_topic_observations(
    connection: &Connection,
) -> Result<Vec<TopicObservationRecord>, MemoryStoreError> {
    let mut event_statement = connection.prepare(
        "SELECT event_id, occurred_at_ms, payload_json FROM curation_events
         WHERE event_kind = 'settled' ORDER BY event_seq",
    )?;
    let events = event_statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(event_statement);
    let mut records = Vec::new();
    for (event_text, occurred_at_ms, payload_json) in events {
        let event_id = parse_event_id(&event_text)?;
        let payload: CurationEventPayload = serde_json::from_str(&payload_json)?;
        let stored = load_topic_observations_for_event(connection, event_id)?;
        if stored.len() != payload.topic_ids.len() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        for (ordinal, projection) in stored.into_iter().enumerate() {
            let record = verify_topic_observation(
                connection,
                &projection,
                event_id,
                occurred_at_ms,
                &payload,
            )?;
            if usize::try_from(record.proposal_ordinal).ok() != Some(ordinal)
                || payload.topic_ids.get(ordinal) != Some(&record.topic_id)
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            records.push(record);
        }
    }
    let total: i64 =
        connection.query_row("SELECT COUNT(*) FROM topic_observations", [], |row| {
            row.get(0)
        })?;
    if i64::try_from(records.len()).ok() != Some(total) {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(records)
}

fn load_topic_observations_for_event(
    connection: &Connection,
    event_id: EventId,
) -> Result<Vec<StoredTopicObservationProjection>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT observation_id, proposal_ordinal, topic_id, lease_id,
                conversation_id, relation, normalized_content_sha256,
                observed_at_ms, record_json, integrity_sha256
         FROM topic_observations WHERE settlement_event_id = ?1
         ORDER BY proposal_ordinal",
    )?;
    statement
        .query_map([event_id.to_string()], |row| {
            Ok(StoredTopicObservationProjection {
                observation_id: row.get(0)?,
                proposal_ordinal: row.get(1)?,
                topic_id: row.get(2)?,
                lease_id: row.get(3)?,
                conversation_id: row.get(4)?,
                relation: row.get(5)?,
                normalized_content_sha256: row.get(6)?,
                observed_at_ms: row.get(7)?,
                record_json: row.get(8)?,
                integrity_sha256: row.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn verify_topic_observation(
    connection: &Connection,
    stored: &StoredTopicObservationProjection,
    event_id: EventId,
    occurred_at_ms: i64,
    payload: &CurationEventPayload,
) -> Result<TopicObservationRecord, MemoryStoreError> {
    let record: TopicObservationRecord = serde_json::from_str(&stored.record_json)?;
    let digest = decode_digest(&stored.integrity_sha256)?;
    if !record.observation_id.is_v7()
        || record.settlement_event_id != event_id
        || record.lease_id != payload.lease_id
        || record.conversation_id != payload.conversation_id
        || record.observed_at_ms != occurred_at_ms
        || record.integrity_sha256 != digest
        || digest_topic_observation(&record)? != digest
        || stored.observation_id != record.observation_id.to_string()
        || stored.proposal_ordinal != i64::from(record.proposal_ordinal)
        || stored.topic_id != record.topic_id.to_string()
        || stored.lease_id != record.lease_id.to_string()
        || stored.conversation_id != record.conversation_id.to_string()
        || stored.relation != encode_curation_relation(record.relation)
        || decode_digest(&stored.normalized_content_sha256)? != record.normalized_content_sha256
        || stored.observed_at_ms != record.observed_at_ms
        || record.proposal.relation != record.relation
        || normalized_claim_digest(&record.proposal.content)? != record.normalized_content_sha256
        || record.sources.len() != record.proposal.source_message_ids.len()
        || !valid_topic_key(&record.proposal.topic_key)
        || record.proposal.confidence_micros > 1_000_000
        || record.proposal.importance_micros > 1_000_000
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    reject_secret(&record.proposal.content).map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    reject_secret(&record.proposal.confidence_reason)
        .map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    let topic = load_memory_topic(connection, record.topic_id)?;
    let current = load_memory_version(
        connection,
        topic.current_memory.memory_id,
        topic.current_memory.version,
    )?;
    if topic.topic_key != record.proposal.topic_key
        || topic.scope_kind != record.proposal.scope_kind
        || current.kind != record.proposal.kind
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_topic_observation_sources(connection, &record, payload)?;
    Ok(record)
}

fn verify_topic_observation_sources(
    connection: &Connection,
    record: &TopicObservationRecord,
    payload: &CurationEventPayload,
) -> Result<(), MemoryStoreError> {
    for (message_id, source) in record
        .proposal
        .source_message_ids
        .iter()
        .zip(&record.sources)
    {
        let message = load_message(connection, *message_id)?;
        if source.source_type != SourceType::OwnerMessage
            || source.source_id != message_id.to_string()
            || source.source_sha256 != message.integrity_sha256
            || message.role != MessageRole::Owner
            || message.conversation_id != record.conversation_id
            || !payload.sources.iter().any(|event_source| {
                event_source.message_id == *message_id
                    && event_source.integrity_sha256 == message.integrity_sha256
            })
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        message_disposition_kind(connection, *message_id)
            .map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    }
    Ok(())
}

fn audit_topic_review_events(connection: &Connection) -> Result<usize, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT event_id, topic_id, owner_id, decision, occurred_at_ms,
                record_json, integrity_sha256
         FROM topic_review_events ORDER BY event_seq",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok(StoredTopicReviewEventProjection {
                event_id: row.get(0)?,
                topic_id: row.get(1)?,
                owner_id: row.get(2)?,
                decision: row.get(3)?,
                occurred_at_ms: row.get(4)?,
                record_json: row.get(5)?,
                integrity_sha256: row.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for stored in &rows {
        verify_topic_review_event(connection, stored)?;
    }
    Ok(rows.len())
}

fn verify_topic_review_event(
    connection: &Connection,
    stored: &StoredTopicReviewEventProjection,
) -> Result<(), MemoryStoreError> {
    let record: TopicReviewEventRecord = serde_json::from_str(&stored.record_json)?;
    let digest = decode_digest(&stored.integrity_sha256)?;
    validate_memory_topic_review(&record.review)
        .map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    if record.integrity_sha256 != digest
        || digest_topic_review_event(&record)? != digest
        || stored.event_id != record.review.event_id.to_string()
        || stored.topic_id != record.review.topic_id.to_string()
        || stored.owner_id != record.review.authorizing_owner_id.to_string()
        || stored.decision != encode_topic_review_decision(record.review.decision)
        || stored.occurred_at_ms != record.review.occurred_at_ms
        || record.before.topic_id != record.review.topic_id
        || record.after.topic_id != record.review.topic_id
        || record.before.integrity_sha256 != record.review.expected_topic_integrity_sha256
        || record.before.current_memory != record.review.expected_current
        || record.before.pending_memory != Some(record.review.expected_pending)
        || record.before.scope.owner_id != record.review.authorizing_owner_id
        || digest_memory_topic(&record.before)? != record.before.integrity_sha256
        || digest_memory_topic(&record.after)? != record.after.integrity_sha256
        || !same_topic_metadata(&record.before, &record.after)
        || record.after.pending_memory.is_some()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let expected_after_current = match record.review.decision {
        MemoryTopicReviewDecision::AcceptPending => record.review.expected_pending,
        MemoryTopicReviewDecision::RetainCurrent => record.review.expected_current,
    };
    if record.after.current_memory != expected_after_current {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_topic_review_memory_event(connection, &record)
}

fn same_topic_metadata(before: &MemoryTopic, after: &MemoryTopic) -> bool {
    before.topic_key == after.topic_key
        && before.scope_kind == after.scope_kind
        && before.scope == after.scope
        && before.applicability == after.applicability
        && before.recurrence_count == after.recurrence_count
        && before.independent_conversation_count == after.independent_conversation_count
        && before.explicit_owner == after.explicit_owner
        && before.lifecycle == after.lifecycle
        && before.created_at_ms == after.created_at_ms
        && before.last_reinforced_at_ms == after.last_reinforced_at_ms
}

fn verify_topic_review_memory_event(
    connection: &Connection,
    record: &TopicReviewEventRecord,
) -> Result<(), MemoryStoreError> {
    let stored: Option<(String, String)> = connection
        .query_row(
            "SELECT memory_id, payload_json FROM memory_events WHERE event_id = ?1",
            [record.review.event_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((memory_id, payload_json)) = stored else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let payload: StateEventPayload = serde_json::from_str(&payload_json)?;
    let expected_state = match record.review.decision {
        MemoryTopicReviewDecision::AcceptPending => MemoryState::OWNER_APPROVED,
        MemoryTopicReviewDecision::RetainCurrent => MemoryState {
            admission: MemoryAdmission::Candidate,
            verification: current_memory_for_reference(connection, record.review.expected_pending)?
                .state
                .verification,
            lifecycle: MemoryLifecycle::Rejected,
        },
    };
    if memory_id != record.review.expected_pending.memory_id.to_string()
        || payload.integrity_sha256 != record.review.expected_pending.integrity_sha256
        || payload.version != record.review.expected_pending.version
        || payload.state != expected_state
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn audit_curation_states(
    connection: &Connection,
) -> Result<(usize, BTreeMap<CurationLeaseId, CurationEventPayload>), MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT conversation_id, watermark_seq, latest_seq, last_activity_at_ms,
                lease_id, lease_claimed_at_ms, lease_expires_at_ms, lease_through_seq
         FROM curation_states ORDER BY conversation_id",
    )?;
    let rows = statement
        .query_map([], stored_curation_state_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    let conversation_count: i64 =
        connection.query_row("SELECT COUNT(*) FROM conversations", [], |row| row.get(0))?;
    if i64::try_from(rows.len()).ok() != Some(conversation_count) {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let mut active_leases = BTreeMap::new();
    for state in &rows {
        audit_curation_state(connection, state, &mut active_leases)?;
    }
    Ok((rows.len(), active_leases))
}

fn stored_curation_state_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StoredCurationState> {
    Ok(StoredCurationState {
        conversation_id: row.get(0)?,
        watermark_seq: row.get(1)?,
        latest_seq: row.get(2)?,
        last_activity_at_ms: row.get(3)?,
        lease_id: row.get(4)?,
        lease_claimed_at_ms: row.get(5)?,
        lease_expires_at_ms: row.get(6)?,
        lease_through_seq: row.get(7)?,
    })
}

fn audit_curation_state(
    connection: &Connection,
    state: &StoredCurationState,
    active_leases: &mut BTreeMap<CurationLeaseId, CurationEventPayload>,
) -> Result<(), MemoryStoreError> {
    let conversation_id = parse_conversation_id(&state.conversation_id)?;
    let record_json: String = connection.query_row(
        "SELECT record_json FROM conversations WHERE conversation_id = ?1",
        [&state.conversation_id],
        |row| row.get(0),
    )?;
    let conversation: ConversationRecord = serde_json::from_str(&record_json)?;
    ensure_conversation_scope(connection, conversation_id, &conversation.scope)?;
    let (maximum_seq, maximum_time): (Option<i64>, Option<i64>) = connection.query_row(
        "SELECT MAX(seq), MAX(occurred_at_ms)
         FROM messages WHERE conversation_id = ?1",
        [&state.conversation_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let expected_activity = maximum_time.map_or(conversation.created_at_ms, |value| {
        value.max(conversation.created_at_ms)
    });
    let watermark_exists = state.watermark_seq == 0
        || connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM messages WHERE conversation_id = ?1 AND seq = ?2
             )",
            params![state.conversation_id, state.watermark_seq],
            |row| row.get::<_, bool>(0),
        )?;
    if state.latest_seq != maximum_seq.unwrap_or(0)
        || state.last_activity_at_ms != expected_activity
        || state.watermark_seq < 0
        || state.watermark_seq > state.latest_seq
        || !watermark_exists
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    audit_active_curation_lease(connection, state, conversation_id, active_leases)
}

fn audit_active_curation_lease(
    connection: &Connection,
    state: &StoredCurationState,
    conversation_id: ConversationId,
    active_leases: &mut BTreeMap<CurationLeaseId, CurationEventPayload>,
) -> Result<(), MemoryStoreError> {
    let values = (
        &state.lease_id,
        state.lease_claimed_at_ms,
        state.lease_expires_at_ms,
        state.lease_through_seq,
    );
    let (Some(lease_text), Some(claimed), Some(expires), Some(through)) = values else {
        return if matches!(values, (None, None, None, None)) {
            Ok(())
        } else {
            Err(MemoryStoreError::IntegrityMismatch)
        };
    };
    let lease_id = parse_curation_lease_id(lease_text)?;
    let lease = load_active_curation_lease(connection, lease_id)?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if lease.conversation_id != conversation_id
        || i64::try_from(lease.after_seq).ok() != Some(state.watermark_seq)
        || lease.claimed_at_ms != claimed
        || lease.expires_at_ms != expires
        || i64::try_from(lease.through_seq).ok() != Some(through)
        || active_leases
            .insert(lease_id, curation_event_payload(&lease))
            .is_some()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn audit_curation_events(
    connection: &Connection,
) -> Result<(usize, BTreeMap<CurationLeaseId, CurationEventGroup>), MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT event_id, conversation_id, lease_id, event_kind,
                occurred_at_ms, payload_json
         FROM curation_events ORDER BY event_seq",
    )?;
    let rows = statement
        .query_map([], stored_curation_event_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    let mut groups = BTreeMap::<CurationLeaseId, CurationEventGroup>::new();
    for event in &rows {
        let (lease_id, payload) = audit_curation_event(connection, event)?;
        groups.entry(lease_id).or_default().push((
            event.event_kind.clone(),
            event.occurred_at_ms,
            payload,
        ));
    }
    Ok((rows.len(), groups))
}

fn stored_curation_event_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StoredCurationEvent> {
    Ok(StoredCurationEvent {
        event_id: row.get(0)?,
        conversation_id: row.get(1)?,
        lease_id: row.get(2)?,
        event_kind: row.get(3)?,
        occurred_at_ms: row.get(4)?,
        payload_json: row.get(5)?,
    })
}

fn audit_curation_event(
    connection: &Connection,
    event: &StoredCurationEvent,
) -> Result<(CurationLeaseId, CurationEventPayload), MemoryStoreError> {
    parse_event_id(&event.event_id)?;
    let conversation_id = parse_conversation_id(&event.conversation_id)?;
    let lease_id = parse_curation_lease_id(&event.lease_id)?;
    let payload: CurationEventPayload = serde_json::from_str(&event.payload_json)?;
    if payload.lease_id != lease_id
        || payload.conversation_id != conversation_id
        || payload.claimed_at_ms < 0
        || payload.expires_at_ms <= payload.claimed_at_ms
        || payload.after_seq >= payload.through_seq
        || !matches!(
            event.event_kind.as_str(),
            "claimed" | "released" | "settled" | "expired"
        )
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let settlement_shape_is_valid = if event.event_kind == "settled" {
        payload.settlement_sha256.is_some()
            && payload.topic_ids.iter().all(|topic_id| topic_id.is_v7())
            && payload
                .topic_ids
                .iter()
                .map(ToString::to_string)
                .collect::<BTreeSet<_>>()
                .len()
                == payload.topic_ids.len()
    } else {
        payload.settlement_sha256.is_none() && payload.topic_ids.is_empty()
    };
    if !settlement_shape_is_valid {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let messages = load_curation_message_range(
        connection,
        conversation_id,
        u64_to_i64(payload.after_seq)?,
        u64_to_i64(payload.through_seq)?,
        payload.source_selection,
    )?;
    let expected_sources = messages
        .iter()
        .map(|message| CurationEventSource {
            message_id: message.message_id,
            integrity_sha256: message.integrity_sha256,
        })
        .collect::<Vec<_>>();
    if payload.sources != expected_sources {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok((lease_id, payload))
}

fn audit_curation_event_groups(
    active_leases: &mut BTreeMap<CurationLeaseId, CurationEventPayload>,
    groups: &BTreeMap<CurationLeaseId, CurationEventGroup>,
) -> Result<(), MemoryStoreError> {
    for (lease_id, events) in groups {
        audit_curation_event_group(active_leases, *lease_id, events)?;
    }
    if !active_leases.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn audit_curation_event_group(
    active_leases: &mut BTreeMap<CurationLeaseId, CurationEventPayload>,
    lease_id: CurationLeaseId,
    events: &CurationEventGroup,
) -> Result<(), MemoryStoreError> {
    let Some((first_kind, first_time, first_payload)) = events.first() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    if first_kind != "claimed" || *first_time != first_payload.claimed_at_ms {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let mut terminal = false;
    for (index, (kind, occurred_at_ms, payload)) in events.iter().enumerate() {
        if !same_curation_event_core(payload, first_payload)
            || index > 0 && (kind == "claimed" || terminal)
            || *occurred_at_ms < first_payload.claimed_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        terminal = audit_curation_terminal(kind, *occurred_at_ms, first_payload, terminal)?;
    }
    match (active_leases.remove(&lease_id), terminal) {
        (Some(active), false) if active == *first_payload => Ok(()),
        (None, true) => Ok(()),
        _ => Err(MemoryStoreError::IntegrityMismatch),
    }
}

fn same_curation_event_core(left: &CurationEventPayload, right: &CurationEventPayload) -> bool {
    left.lease_id == right.lease_id
        && left.conversation_id == right.conversation_id
        && left.after_seq == right.after_seq
        && left.through_seq == right.through_seq
        && left.source_selection == right.source_selection
        && left.claimed_at_ms == right.claimed_at_ms
        && left.expires_at_ms == right.expires_at_ms
        && left.sources == right.sources
}

fn audit_curation_terminal(
    kind: &str,
    occurred_at_ms: i64,
    payload: &CurationEventPayload,
    terminal: bool,
) -> Result<bool, MemoryStoreError> {
    match kind {
        "claimed" => Ok(terminal),
        "released" | "settled" if occurred_at_ms < payload.expires_at_ms => Ok(true),
        "expired" if occurred_at_ms >= payload.expires_at_ms => Ok(true),
        _ => Err(MemoryStoreError::IntegrityMismatch),
    }
}

fn audit_messages(store: &MemoryStore) -> Result<(usize, usize), MemoryStoreError> {
    let messages = collect_messages(&store.connection)?;
    let mut owner_time_contexts = 0_usize;
    for message in &messages {
        verify_message(message)?;
        let inbox_count = count_for_id(
            &store.connection,
            "SELECT count(*) FROM inbox WHERE source_message_id = ?1",
            &message.message_id.to_string(),
        )?;
        let time_count = count_for_id(
            &store.connection,
            "SELECT count(*) FROM time_contexts WHERE message_id = ?1",
            &message.message_id.to_string(),
        )?;
        if message.role == MessageRole::Owner {
            if inbox_count != 1 || time_count != 1 {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            store.time_context(message.message_id)?;
            owner_time_contexts = owner_time_contexts
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidStoredValue("integrity count"))?;
        } else if message.role == MessageRole::Controller && inbox_count == 1 {
            let causal_source: bool = store.connection.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM causal_replans
                     WHERE source_message_id = ?1
                 )",
                [message.message_id.to_string()],
                |row| row.get(0),
            )?;
            if time_count != 0 || !causal_source {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        } else if inbox_count != 0 || time_count != 0 {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok((messages.len(), owner_time_contexts))
}

fn audit_inbox(connection: &Connection) -> Result<usize, MemoryStoreError> {
    let rows = collect_pairs(
        connection,
        "SELECT record_json, integrity_sha256 FROM inbox ORDER BY inbox_entry_id",
    )?;
    for (record_json, digest) in &rows {
        let record = decode_inbox_entry(record_json, digest)?;
        verify_inbox_projection(connection, &record)?;
    }
    Ok(rows.len())
}

fn decode_inbox_entry(
    record_json: &str,
    stored_digest: &[u8],
) -> Result<InboxEntry, MemoryStoreError> {
    let record: InboxEntry = serde_json::from_str(record_json)?;
    let stored_digest = decode_digest(stored_digest)?;
    if !record.inbox_entry_id.is_v7()
        || !record.source_message_id.is_v7()
        || !record.conversation_id.is_v7()
        || !record.branch_id.is_v7()
        || record.enqueued_at_ms < 0
        || record.integrity_sha256 != stored_digest
        || digest_inbox_entry(&record)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn verify_inbox_projection(
    connection: &Connection,
    record: &InboxEntry,
) -> Result<(), MemoryStoreError> {
    let stored: (String, String, String, i64, String, Vec<u8>) = connection
        .query_row(
            "SELECT source_message_id, conversation_id, branch_id,
                    enqueued_at_ms, record_json, integrity_sha256
             FROM inbox WHERE inbox_entry_id = ?1",
            [record.inbox_entry_id.to_string()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let source_matches: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM messages m
            WHERE m.message_id = ?1
              AND m.conversation_id = ?2 AND m.branch_id = ?3
              AND m.occurred_at_ms = ?4
              AND (
                  m.role = 'owner' OR
                  (m.role = 'controller' AND EXISTS(
                      SELECT 1 FROM causal_replans r
                      WHERE r.source_message_id = m.message_id
                        AND r.inbox_entry_id = ?5
                  ))
              )
         )",
        params![
            record.source_message_id.to_string(),
            record.conversation_id.to_string(),
            record.branch_id.to_string(),
            record.enqueued_at_ms,
            record.inbox_entry_id.to_string(),
        ],
        |row| row.get(0),
    )?;
    if stored.0 != record.source_message_id.to_string()
        || stored.1 != record.conversation_id.to_string()
        || stored.2 != record.branch_id.to_string()
        || stored.3 != record.enqueued_at_ms
        || stored.4 != checked_json(record)?
        || decode_digest(&stored.5)? != record.integrity_sha256
        || !source_matches
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn audit_dispositions(connection: &Connection) -> Result<usize, MemoryStoreError> {
    let rows = collect_text_rows(
        connection,
        "SELECT disposition_id FROM dispositions ORDER BY disposition_id",
    )?;
    for disposition_id in &rows {
        let disposition = load_disposition(connection, parse_disposition_id(disposition_id)?)?;
        let inbox = load_inbox_entry(connection, disposition.inbox_entry_id)?;
        if disposition.occurred_at_ms < inbox.enqueued_at_ms {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(rows.len())
}

fn audit_external_context_exposures(connection: &Connection) -> Result<usize, MemoryStoreError> {
    let rows = collect_text_rows(
        connection,
        "SELECT exposure_id FROM external_context_exposures ORDER BY exposure_seq",
    )?;
    for exposure_id in &rows {
        let exposure = load_external_context_exposure(connection, parse_event_id(exposure_id)?)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let forbidden_later_curation: bool = connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM curation_events
                WHERE conversation_id = ?1 AND event_seq > ?2
                  AND event_kind IN ('claimed', 'settled')
             )",
            params![
                exposure.conversation_id.to_string(),
                u64_to_i64(exposure.prior_curation_event_seq)?
            ],
            |row| row.get(0),
        )?;
        if forbidden_later_curation {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    let active_exposed_lease: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM curation_states state
            JOIN external_context_exposures exposure
              ON exposure.conversation_id = state.conversation_id
            WHERE state.lease_id IS NOT NULL
         )",
        [],
        |row| row.get(0),
    )?;
    if active_exposed_lease {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(rows.len())
}

fn audit_turn_attachments(
    connection: &Connection,
    evidence: &EvidenceStore,
) -> Result<usize, MemoryStoreError> {
    let rows = collect_text_rows(
        connection,
        "SELECT attachment_id FROM turn_attachments ORDER BY attachment_id",
    )?;
    for attachment_id in &rows {
        let manifest = load_turn_attachment(connection, parse_attachment_id(attachment_id)?)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        verify_turn_attachment_evidence(evidence, &manifest)?;
        if manifest.content_mode == TurnAttachmentContentMode::UntrustedUtf8 {
            let bytes = evidence.read_verified(
                manifest.object_sha256,
                manifest.object_bytes,
                MAX_TURN_ATTACHMENT_BYTES,
            )?;
            let text =
                std::str::from_utf8(&bytes).map_err(|_| MemoryStoreError::IntegrityMismatch)?;
            reject_secret(text)?;
        }
    }
    Ok(rows.len())
}

fn audit_source_deletion_tombstones(connection: &Connection) -> Result<usize, MemoryStoreError> {
    let rows = collect_text_rows(
        connection,
        "SELECT operation_id FROM source_deletion_tombstones ORDER BY operation_id",
    )?;
    for operation_id in &rows {
        let operation_id = parse_event_id(operation_id)?;
        load_source_deletion_receipt(connection, operation_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
    }
    Ok(rows.len())
}

fn audit_conversation_deletion_tombstones(
    connection: &Connection,
) -> Result<usize, MemoryStoreError> {
    let rows = collect_text_rows(
        connection,
        "SELECT operation_id FROM conversation_deletion_tombstones ORDER BY operation_id",
    )?;
    for operation_text in &rows {
        let receipt =
            load_conversation_deletion_receipt(connection, parse_event_id(operation_text)?)?
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let conversation_id = receipt.conversation_id.to_string();
        for sql in [
            "SELECT EXISTS(SELECT 1 FROM conversations WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM branches WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM messages WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM external_context_exposures WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM turn_attachments WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM curation_states WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM curation_events WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM inbox WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM topic_observations WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM capsules WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM compaction_revisions WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM working_context_artifacts WHERE conversation_id = ?1)",
            "SELECT EXISTS(SELECT 1 FROM retrieval_audits WHERE conversation_id = ?1)",
        ] {
            let remains: bool = connection.query_row(sql, [&conversation_id], |row| row.get(0))?;
            if remains {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
    }
    Ok(rows.len())
}

fn audit_retrieval_audits(connection: &Connection) -> Result<usize, MemoryStoreError> {
    let rows = collect_text_rows(
        connection,
        "SELECT audit_id FROM retrieval_audits ORDER BY occurred_at_ms, audit_id",
    )?;
    for audit_id in &rows {
        load_retrieval_audit(connection, parse_event_id(audit_id)?)?;
    }
    Ok(rows.len())
}

const LOGICAL_STATE_QUERIES: &[(&str, &str)] = &[
    (
        "schema_migrations",
        "SELECT json_array(version, name, applied_at_ms)
             FROM schema_migrations ORDER BY version",
    ),
    (
        "memory_controls",
        "SELECT json_array(control_key, owner_id, profile_id, version,
                               recall_enabled, proposals_enabled, updated_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM memory_controls ORDER BY control_key",
    ),
    (
        "memory_control_events",
        "SELECT json_array(event_seq, event_id, control_key, version,
                               event_kind, occurred_at_ms, payload_json)
             FROM memory_control_events ORDER BY event_seq",
    ),
    (
        "memory_storage_quotas",
        "SELECT json_array(owner_id, version, limit_bytes, updated_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM memory_storage_quotas ORDER BY owner_id",
    ),
    (
        "memory_storage_quota_events",
        "SELECT json_array(event_seq, event_id, owner_id, version,
                               event_kind, occurred_at_ms, payload_json)
             FROM memory_storage_quota_events ORDER BY event_seq",
    ),
    (
        "conversation_deletion_tombstones",
        "SELECT json_array(operation_id, owner_id, conversation_id,
                               lower(hex(deleted_conversation_sha256)), occurred_at_ms,
                               lower(hex(purged_source_set_sha256)), record_json,
                               lower(hex(integrity_sha256)))
             FROM conversation_deletion_tombstones ORDER BY operation_id",
    ),
    (
        "conversations",
        "SELECT json_array(conversation_id, record_json,
                               lower(hex(integrity_sha256)))
             FROM conversations ORDER BY conversation_id",
    ),
    (
        "branches",
        "SELECT json_array(branch_id, record_json,
                               lower(hex(integrity_sha256)))
             FROM branches ORDER BY branch_id",
    ),
    (
        "messages",
        "SELECT json_array(seq, message_id, conversation_id, branch_id,
                               role, content, occurred_at_ms, parent_message_id,
                               retry_of_message_id, edit_of_message_id,
                               lower(hex(integrity_sha256)))
             FROM messages ORDER BY seq",
    ),
    (
        "external_context_exposures",
        "SELECT json_array(exposure_seq, exposure_id, owner_id, conversation_id,
                               branch_id, context_kind, source_id,
                               lower(hex(source_sha256)), observed_at_ms,
                               recorded_at_ms, prior_curation_event_seq, record_json,
                               lower(hex(integrity_sha256)))
             FROM external_context_exposures ORDER BY exposure_seq",
    ),
    (
        "turn_attachments",
        "SELECT json_array(attachment_id, exposure_id, owner_id, conversation_id,
                               branch_id, message_id, original_name, relative_path,
                               media_type, content_mode, lower(hex(object_sha256)),
                               object_bytes, observed_at_ms, recorded_at_ms,
                               grants_capability, record_json,
                               lower(hex(integrity_sha256)))
             FROM turn_attachments ORDER BY attachment_id",
    ),
    (
        "curation_states",
        "SELECT json_array(conversation_id, watermark_seq, latest_seq,
                               last_activity_at_ms, lease_id, lease_claimed_at_ms,
                               lease_expires_at_ms, lease_through_seq)
             FROM curation_states ORDER BY conversation_id",
    ),
    (
        "curation_events",
        "SELECT json_array(event_seq, event_id, conversation_id, lease_id,
                               event_kind, occurred_at_ms, payload_json)
             FROM curation_events ORDER BY event_seq",
    ),
    (
        "time_contexts",
        "SELECT json_array(message_id, record_json,
                               lower(hex(integrity_sha256)))
             FROM time_contexts ORDER BY message_id",
    ),
    (
        "inbox",
        "SELECT json_array(inbox_entry_id, record_json,
                               lower(hex(integrity_sha256)))
             FROM inbox ORDER BY inbox_entry_id",
    ),
    (
        "dispositions",
        "SELECT json_array(disposition_id, record_json,
                               lower(hex(integrity_sha256)))
             FROM dispositions ORDER BY disposition_id",
    ),
    (
        "memory_versions",
        "SELECT json_array(memory_id, version, record_json,
                               lower(hex(integrity_sha256)))
             FROM memory_versions ORDER BY memory_id, version",
    ),
    (
        "memory_heads",
        "SELECT json_array(memory_id, current_version, admission, verification,
                               lifecycle, updated_at_ms)
             FROM memory_heads ORDER BY memory_id",
    ),
    (
        "memory_events",
        "SELECT json_array(event_seq, event_id, memory_id, version,
                               event_kind, occurred_at_ms, payload_json)
             FROM memory_events ORDER BY event_seq",
    ),
    (
        "memory_fts",
        "SELECT json_array(stable_id, version, scope_partition, content)
             FROM memory_fts ORDER BY stable_id, version, scope_partition, content",
    ),
    (
        "memory_topics",
        "SELECT json_array(topic_id, lower(hex(topic_identity_sha256)),
                               topic_key, scope_kind, current_memory_id,
                               current_memory_version, lower(hex(current_memory_sha256)),
                               pending_memory_id, pending_memory_version,
                               lower(hex(pending_memory_sha256)), recurrence_count,
                               independent_conversation_count, explicit_owner,
                               lifecycle, created_at_ms, last_reinforced_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM memory_topics ORDER BY topic_id",
    ),
    (
        "topic_observations",
        "SELECT json_array(observation_seq, observation_id, settlement_event_id,
                               proposal_ordinal, topic_id, lease_id, conversation_id,
                               relation, lower(hex(normalized_content_sha256)),
                               observed_at_ms, record_json, lower(hex(integrity_sha256)))
             FROM topic_observations ORDER BY observation_seq",
    ),
    (
        "topic_review_events",
        "SELECT json_array(event_seq, event_id, topic_id, owner_id, decision,
                               occurred_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM topic_review_events ORDER BY event_seq",
    ),
    (
        "knowledge_versions",
        "SELECT json_array(knowledge_id, version, record_json,
                               lower(hex(integrity_sha256)))
             FROM knowledge_versions ORDER BY knowledge_id, version",
    ),
    (
        "knowledge_heads",
        "SELECT json_array(knowledge_id, current_version, admission, verification,
                               lifecycle, updated_at_ms)
             FROM knowledge_heads ORDER BY knowledge_id",
    ),
    (
        "knowledge_events",
        "SELECT json_array(event_seq, event_id, knowledge_id, version,
                               event_kind, occurred_at_ms, payload_json)
             FROM knowledge_events ORDER BY event_seq",
    ),
    (
        "knowledge_fts",
        "SELECT json_array(stable_id, version, scope_partition, content)
             FROM knowledge_fts ORDER BY stable_id, version, scope_partition, content",
    ),
    (
        "retrieval_audits",
        "SELECT json_array(audit_id, owner_id, profile_id, project_id,
                               conversation_id, task_id, branch_id,
                               workspace_revision, applicable_at_ms, occurred_at_ms,
                               angle_count, selected_count, excluded_count,
                               record_json, lower(hex(integrity_sha256)))
             FROM retrieval_audits ORDER BY occurred_at_ms, audit_id",
    ),
    (
        "source_deletion_tombstones",
        "SELECT json_array(operation_id, owner_id, source_type, source_id,
                               lower(hex(source_sha256)), occurred_at_ms,
                               memory_rewritten, memory_deleted,
                               knowledge_rewritten, knowledge_deleted,
                               record_json, lower(hex(integrity_sha256)))
             FROM source_deletion_tombstones ORDER BY operation_id",
    ),
    (
        "capsules",
        "SELECT json_array(capsule_id, task_id, version, record_json,
                               lower(hex(integrity_sha256)))
             FROM capsules ORDER BY task_id, version",
    ),
    (
        "capsule_heads",
        "SELECT json_array(task_id, capsule_id, version,
                               workspace_revision, updated_at_ms)
             FROM capsule_heads ORDER BY task_id",
    ),
    (
        "compaction_revisions",
        "SELECT json_array(compaction_id, version, previous_compaction_id,
                               owner_id, profile_id, project_id, conversation_id,
                               branch_id, through_seq, block_count,
                               source_message_count, lower(hex(source_set_sha256)),
                               created_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM compaction_revisions ORDER BY compaction_id",
    ),
    (
        "compaction_blocks",
        "SELECT json_array(compaction_id, ordinal, block_id, kind, fidelity,
                               source_started_at_ms, source_ended_at_ms,
                               lower(hex(source_set_sha256)), record_json,
                               lower(hex(integrity_sha256)))
             FROM compaction_blocks ORDER BY compaction_id, ordinal",
    ),
    (
        "compaction_heads",
        "SELECT json_array(branch_id, compaction_id, version,
                               through_seq, updated_at_ms)
             FROM compaction_heads ORDER BY branch_id",
    ),
    (
        "compaction_events",
        "SELECT json_array(event_seq, event_id, compaction_id, branch_id,
                               version, event_kind, occurred_at_ms, payload_json)
             FROM compaction_events ORDER BY event_seq",
    ),
    (
        "working_context_artifacts",
        "SELECT json_array(artifact_id, owner_id, profile_id, project_id,
                               conversation_id, task_id, branch_id,
                               workspace_revision, kind,
                               lower(hex(source_set_sha256)),
                               lower(hex(content_sha256)),
                               lower(hex(compressed_sha256)), original_utf8_bytes,
                               compressed_bytes, created_at_ms, expires_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM working_context_artifacts ORDER BY artifact_id",
    ),
    (
        "working_context_artifact_sources",
        "SELECT json_array(artifact_id, ordinal, domain, source_id, version,
                               lower(hex(integrity_sha256)))
             FROM working_context_artifact_sources ORDER BY artifact_id, ordinal",
    ),
    (
        "working_context_artifact_heads",
        "SELECT json_array(artifact_id, status, updated_at_ms)
             FROM working_context_artifact_heads ORDER BY artifact_id",
    ),
    (
        "working_context_artifact_events",
        "SELECT json_array(event_seq, event_id, artifact_id, event_kind,
                               occurred_at_ms, payload_json)
             FROM working_context_artifact_events ORDER BY event_seq",
    ),
    (
        "durable_goals",
        "SELECT json_array(goal_id, owner_id, profile_id, project_id,
                               conversation_id, task_id, source_message_id,
                               created_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM durable_goals ORDER BY goal_id",
    ),
    (
        "plan_revisions",
        "SELECT json_array(plan_id, revision, goal_id, previous_revision,
                               lower(hex(previous_integrity_sha256)),
                               source_disposition_id, created_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM plan_revisions ORDER BY plan_id, revision",
    ),
    (
        "plan_nodes",
        "SELECT json_array(plan_id, plan_revision, node_id, parent_node_id,
                               record_json, lower(hex(integrity_sha256)))
             FROM plan_nodes ORDER BY plan_id, plan_revision, node_id",
    ),
    (
        "plan_node_dependencies",
        "SELECT json_array(plan_id, plan_revision, node_id, dependency_node_id)
             FROM plan_node_dependencies
             ORDER BY plan_id, plan_revision, node_id, dependency_node_id",
    ),
    (
        "plan_heads",
        "SELECT json_array(plan_id, goal_id, revision,
                               lower(hex(revision_integrity_sha256)), record_json,
                               lower(hex(integrity_sha256)))
             FROM plan_heads ORDER BY plan_id",
    ),
    (
        "active_goal_heads",
        "SELECT json_array(task_id, goal_id, plan_id, plan_revision,
                               lower(hex(plan_integrity_sha256)), updated_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM active_goal_heads ORDER BY task_id",
    ),
    (
        "delivery_profile_events",
        "SELECT json_array(event_seq, event_id, task_id, owner_id, revision,
                               lower(hex(prior_head_sha256)), profile,
                               selected_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM delivery_profile_events ORDER BY event_seq",
    ),
    (
        "delivery_profile_heads",
        "SELECT json_array(task_id, owner_id, revision, profile,
                               last_event_id, updated_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM delivery_profile_heads ORDER BY task_id",
    ),
    (
        "plan_revision_events",
        "SELECT json_array(event_seq, event_id, plan_id, revision, event_kind,
                               occurred_at_ms, payload_json)
             FROM plan_revision_events ORDER BY event_seq",
    ),
    (
        "plan_node_events",
        "SELECT json_array(event_seq, event_id, plan_id, plan_revision,
                               node_id, prior_status, status, attempt_count,
                               occurred_at_ms, workspace_revision, record_json,
                               lower(hex(integrity_sha256)))
             FROM plan_node_events ORDER BY event_seq",
    ),
    (
        "plan_node_heads",
        "SELECT json_array(plan_id, plan_revision, node_id, status,
                               attempt_count, last_event_id, updated_at_ms,
                               workspace_revision, record_json,
                               lower(hex(integrity_sha256)))
             FROM plan_node_heads ORDER BY plan_id, plan_revision, node_id",
    ),
    (
        "causal_replans",
        "SELECT json_array(replan_id, goal_id, exhausted_problem_id,
                               exhausted_attempt_id, exhausted_candidate_id,
                               lower(hex(exhausted_lineage_sha256)), plan_id,
                               prior_plan_revision,
                               lower(hex(prior_plan_integrity_sha256)),
                               prior_node_id, lower(hex(failure_evidence_sha256)),
                               lower(hex(prior_hypothesis_sha256)),
                               lower(hex(new_hypothesis_sha256)),
                               material_change_kind,
                               lower(hex(material_change_sha256)),
                               lower(hex(discriminating_check_sha256)),
                               lower(hex(requirements_sha256)),
                               lower(hex(verifier_identity_sha256)),
                               successor_plan_revision,
                               lower(hex(successor_plan_integrity_sha256)),
                               source_message_id, inbox_entry_id,
                               source_disposition_id, created_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM causal_replans ORDER BY replan_id",
    ),
    (
        "worker_registrations",
        "SELECT json_array(worker_id, registered_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM worker_registrations ORDER BY worker_id",
    ),
    (
        "worker_lease_events",
        "SELECT json_array(event_seq, event_id, task_id, lane, lease_id,
                               worker_id, generation, event_kind, occurred_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM worker_lease_events ORDER BY event_seq",
    ),
    (
        "worker_lease_heads",
        "SELECT json_array(task_id, lane, lease_id, worker_id, generation,
                               status, plan_id, plan_revision,
                               lower(hex(plan_integrity_sha256)), acquired_at_ms,
                               last_heartbeat_at_ms, expires_at_ms,
                               hard_deadline_at_ms, transition_count,
                               last_event_id, last_checkpoint_id,
                               lower(hex(last_checkpoint_sha256)), record_json,
                               lower(hex(integrity_sha256)))
             FROM worker_lease_heads ORDER BY task_id, lane",
    ),
    (
        "worker_checkpoints",
        "SELECT json_array(checkpoint_id, lease_id, worker_id, task_id,
                               generation, plan_id, plan_revision, capsule_id,
                               created_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM worker_checkpoints ORDER BY lease_id, created_at_ms, checkpoint_id",
    ),
    (
        "worker_checkpoint_heads",
        "SELECT json_array(lease_id, checkpoint_id,
                               lower(hex(checkpoint_sha256)), updated_at_ms)
             FROM worker_checkpoint_heads ORDER BY lease_id",
    ),
    (
        "model_turn_requests",
        "SELECT json_array(turn_id, task_id, lane, worker_id, lease_id,
                               lease_generation, plan_id, plan_revision, priority,
                               queued_at_ms, must_start_by_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM model_turn_requests ORDER BY turn_id",
    ),
    (
        "model_turn_bindings",
        "SELECT json_array(idempotency_key, turn_id, task_id, lane, plan_id,
                               plan_revision, node_id, request_id, bound_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM model_turn_bindings ORDER BY idempotency_key",
    ),
    (
        "nested_model_turn_bindings",
        "SELECT json_array(parent_action_attempt_id, child_ordinal, operation,
                               operation_attempt, turn_id, bound_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM nested_model_turn_bindings
             ORDER BY parent_action_attempt_id, child_ordinal",
    ),
    (
        "model_turn_dispatch_bindings",
        "SELECT json_array(execution_id, turn_id, dispatch_event_id, request_id,
                               dispatched_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM model_turn_dispatch_bindings ORDER BY execution_id",
    ),
    (
        "model_turn_terminal_results",
        "SELECT json_array(execution_id, turn_id, request_id, outcome,
                               completed_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM model_turn_terminal_results ORDER BY execution_id",
    ),
    (
        "model_turn_events",
        "SELECT json_array(event_seq, event_id, turn_id, event_kind,
                               occurred_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM model_turn_events ORDER BY event_seq",
    ),
    (
        "model_turn_heads",
        "SELECT json_array(turn_id, status, event_count, last_event_id,
                               updated_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM model_turn_heads ORDER BY turn_id",
    ),
    (
        "model_permit_head",
        "SELECT json_array(permit_key, generation, current_turn_id,
                               transition_count, updated_at_ms, last_event_id,
                               record_json, lower(hex(integrity_sha256)))
             FROM model_permit_head ORDER BY permit_key",
    ),
    (
        "notification_events",
        "SELECT json_array(notification_seq, notification_id, owner_id,
                               event_kind, severity, source_event_id,
                               subject_type, subject_id, created_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM notification_events ORDER BY notification_seq",
    ),
    (
        "notification_ack_events",
        "SELECT json_array(event_seq, event_id, owner_id, consumer_id,
                               prior_notification_seq, notification_seq,
                               occurred_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM notification_ack_events ORDER BY event_seq",
    ),
    (
        "notification_delivery_heads",
        "SELECT json_array(owner_id, consumer_id, notification_seq,
                               updated_at_ms, last_event_id, record_json,
                               lower(hex(integrity_sha256)))
             FROM notification_delivery_heads ORDER BY owner_id, consumer_id",
    ),
    (
        "resource_pressure_observations",
        "SELECT json_array(observation_id, event_id, observed_at_ms,
                               lower(hex(evidence_sha256)),
                               lower(hex(monitor_identity_sha256)),
                               lower(hex(cgroup_identity_sha256)),
                               lower(hex(policy_sha256)), classification,
                               record_json, lower(hex(integrity_sha256)))
             FROM resource_pressure_observations ORDER BY observation_id",
    ),
    (
        "resource_pressure_events",
        "SELECT json_array(event_seq, event_id, observation_id, prior_state,
                               state, consecutive_degraded, consecutive_healthy,
                               occurred_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM resource_pressure_events ORDER BY event_seq",
    ),
    (
        "resource_pressure_head",
        "SELECT json_array(singleton, state, consecutive_degraded,
                               consecutive_healthy, last_observation_id,
                               last_event_id, updated_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM resource_pressure_head ORDER BY singleton",
    ),
    (
        "action_attempts",
        "SELECT json_array(attempt_id, controller_action_id, task_id, lane,
                               worker_id, lease_id, lease_generation, plan_id,
                               plan_revision, node_id, node_attempt_count,
                               tool_name, catalog_revision, prepared_at_ms,
                               hard_deadline_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM action_attempts ORDER BY attempt_id",
    ),
    (
        "action_attempt_events",
        "SELECT json_array(event_seq, event_id, attempt_id, state,
                               event_count, occurred_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM action_attempt_events ORDER BY event_seq",
    ),
    (
        "action_attempt_heads",
        "SELECT json_array(attempt_id, state, event_count, last_event_id,
                               updated_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM action_attempt_heads ORDER BY attempt_id",
    ),
    (
        "stage_issues",
        "SELECT json_array(issue_id, lower(hex(fingerprint_sha256)), task_id,
                               plan_id, plan_revision, node_id,
                               node_attempt_count, source_kind, action_attempt_id,
                               tool, error_code, occurred_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM stage_issues ORDER BY issue_id",
    ),
    (
        "stage_issue_events",
        "SELECT json_array(event_seq, event_id, issue_id, event_kind, phase,
                               event_count, occurred_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM stage_issue_events ORDER BY event_seq",
    ),
    (
        "stage_issue_heads",
        "SELECT json_array(issue_id, phase, event_count, verification,
                               last_event_id, updated_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM stage_issue_heads ORDER BY issue_id",
    ),
    (
        "completion_candidates",
        "SELECT json_array(candidate_id, task_id, goal_id, plan_id,
                               plan_revision, node_id, node_attempt_count,
                               workspace_revision,
                               lower(hex(candidate_revision_sha256)),
                               repair_problem_id, repair_attempt_id, frozen_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM completion_candidates ORDER BY candidate_id",
    ),
    (
        "completion_audit_requests",
        "SELECT json_array(audit_id, candidate_id, model_turn_id,
                               requested_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM completion_audit_requests ORDER BY audit_id",
    ),
    (
        "completion_audit_generation_turns",
        "SELECT json_array(audit_id, generation_ordinal, model_turn_id,
                               request_id, requested_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM completion_audit_generation_turns
             ORDER BY audit_id, generation_ordinal",
    ),
    (
        "completion_audit_results",
        "SELECT json_array(audit_id, candidate_id, disposition,
                               repair_problem_id, settled_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM completion_audit_results ORDER BY audit_id",
    ),
    (
        "repair_problems",
        "SELECT json_array(problem_id, goal_id,
                               lower(hex(normalized_lineage_sha256)), kind,
                               opened_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM repair_problems ORDER BY problem_id",
    ),
    (
        "repair_attempts",
        "SELECT json_array(attempt_id, problem_id, candidate_id, ordinal,
                               started_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM repair_attempts ORDER BY problem_id, ordinal",
    ),
    (
        "repair_problem_events",
        "SELECT json_array(event_seq, event_id, problem_id, event_kind, state,
                               event_count, failed_repairs, occurred_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM repair_problem_events ORDER BY event_seq",
    ),
    (
        "repair_problem_heads",
        "SELECT json_array(problem_id, state, event_count, failed_repairs,
                               current_attempt_id, last_event_id, updated_at_ms,
                               record_json, lower(hex(integrity_sha256)))
             FROM repair_problem_heads ORDER BY problem_id",
    ),
    (
        "completion_verifications",
        "SELECT json_array(verification_id, candidate_id, audit_id, passed,
                               repair_problem_id, verified_at_ms, record_json,
                               lower(hex(integrity_sha256)))
             FROM completion_verifications ORDER BY verification_id",
    ),
];

pub(crate) fn logical_state_digest(
    connection: &Connection,
) -> Result<Sha256Digest, MemoryStoreError> {
    let mut hasher = Sha256::new();
    hash_state_field(&mut hasher, b"local-ai-memory-logical-state-v24");
    for (name, sql) in LOGICAL_STATE_QUERIES {
        hash_state_field(&mut hasher, name.as_bytes());
        let rows = collect_text_rows(connection, sql)?;
        hash_state_field(&mut hasher, &(rows.len() as u128).to_be_bytes());
        for row in rows {
            hash_state_field(&mut hasher, row.as_bytes());
        }
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

fn hash_state_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u128).to_be_bytes());
    hasher.update(value);
}

pub(crate) fn load_message(
    connection: &Connection,
    message_id: MessageId,
) -> Result<MessageRecord, MemoryStoreError> {
    let record = connection
        .query_row(
            "SELECT seq, message_id, conversation_id, branch_id, role, content,
                    occurred_at_ms, parent_message_id, retry_of_message_id,
                    edit_of_message_id, integrity_sha256
             FROM messages WHERE message_id = ?1",
            [message_id.to_string()],
            message_from_row,
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    verify_message(&record)?;
    Ok(record)
}

fn load_inbox_entry(
    connection: &Connection,
    inbox_entry_id: InboxEntryId,
) -> Result<InboxEntry, MemoryStoreError> {
    let (record_json, digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256
             FROM inbox WHERE inbox_entry_id = ?1",
            [inbox_entry_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record = decode_inbox_entry(&record_json, &digest)?;
    if record.inbox_entry_id != inbox_entry_id {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_inbox_projection(connection, &record)?;
    Ok(record)
}

fn load_disposition(
    connection: &Connection,
    disposition_id: local_ai_core::DispositionId,
) -> Result<Disposition, MemoryStoreError> {
    let stored: StoredDispositionProjection = connection
        .query_row(
            "SELECT inbox_entry_id, kind, goal_id, plan_id, plan_revision,
                    occurred_at_ms, record_json, integrity_sha256
             FROM dispositions WHERE disposition_id = ?1",
            [disposition_id.to_string()],
            |row| {
                Ok(StoredDispositionProjection {
                    inbox_entry_id: row.get(0)?,
                    kind: row.get(1)?,
                    goal_id: row.get(2)?,
                    plan_id: row.get(3)?,
                    plan_revision: row.get(4)?,
                    occurred_at_ms: row.get(5)?,
                    record_json: row.get(6)?,
                    integrity_sha256: row.get(7)?,
                })
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: Disposition = serde_json::from_str(&stored.record_json)?;
    validate_disposition(&record)?;
    let digest = decode_digest(&stored.integrity_sha256)?;
    let plan_revision = record.plan_revision.map(u64_to_i64).transpose()?;
    if record.disposition_id != disposition_id
        || Sha256Digest::hash(stored.record_json.as_bytes()) != digest
        || stored.inbox_entry_id != record.inbox_entry_id.to_string()
        || stored.kind != encode_disposition(record.kind)
        || stored.goal_id != record.goal_id.map(|value| value.to_string())
        || stored.plan_id != record.plan_id.map(|value| value.to_string())
        || stored.plan_revision != plan_revision
        || stored.occurred_at_ms != record.occurred_at_ms
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

struct StoredDispositionProjection {
    inbox_entry_id: String,
    kind: String,
    goal_id: Option<String>,
    plan_id: Option<String>,
    plan_revision: Option<i64>,
    occurred_at_ms: i64,
    record_json: String,
    integrity_sha256: Vec<u8>,
}

fn count_for_id(
    connection: &Connection,
    sql: &str,
    identity: &str,
) -> Result<usize, MemoryStoreError> {
    let count: i64 = connection.query_row(sql, [identity], |row| row.get(0))?;
    usize::try_from(count).map_err(|_| MemoryStoreError::InvalidStoredValue("integrity count"))
}

fn verify_fts_projection(connection: &Connection, domain: &str) -> Result<(), MemoryStoreError> {
    verify_search_projection_columns(connection, domain, true)?;
    let canonical = canonical_search_projection_digest(connection, domain)?;
    let indexed = search_projection_digest(connection, domain)?;
    if canonical != indexed {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_fts_row_mapping(connection, domain)
}

fn verify_fts_row_mapping(connection: &Connection, domain: &str) -> Result<(), MemoryStoreError> {
    let (fts_sql, mapping_sql, matching_sql) = match domain {
        "memory" => (
            "SELECT count(*) FROM memory_fts",
            "SELECT count(*) FROM memory_fts_rows",
            "SELECT count(*)
             FROM memory_fts_rows r
             JOIN memory_fts f
               ON f.rowid = r.fts_rowid AND f.stable_id = r.stable_id",
        ),
        "knowledge" => (
            "SELECT count(*) FROM knowledge_fts",
            "SELECT count(*) FROM knowledge_fts_rows",
            "SELECT count(*)
             FROM knowledge_fts_rows r
             JOIN knowledge_fts f
               ON f.rowid = r.fts_rowid AND f.stable_id = r.stable_id",
        ),
        _ => return Err(MemoryStoreError::InvalidInput("retrieval domain")),
    };
    let fts_rows: i64 = connection.query_row(fts_sql, [], |row| row.get(0))?;
    let mapping_rows: i64 = connection.query_row(mapping_sql, [], |row| row.get(0))?;
    let matching_rows: i64 = connection.query_row(matching_sql, [], |row| row.get(0))?;
    if fts_rows == mapping_rows && fts_rows == matching_rows {
        Ok(())
    } else {
        Err(MemoryStoreError::IntegrityMismatch)
    }
}

fn verify_legacy_v6_fts_projection(
    connection: &Connection,
    domain: &str,
) -> Result<(), MemoryStoreError> {
    verify_search_projection_columns(connection, domain, false)?;
    let (canonical_count_sql, canonical_rows_sql, indexed_count_sql, indexed_rows_sql) =
        match domain {
            "memory" => (
                "SELECT count(*)
                 FROM memory_heads h
                 JOIN memory_versions v
                   ON v.memory_id = h.memory_id AND v.version = h.current_version
                 WHERE h.admission = 'recallable' AND h.lifecycle = 'current'
                   AND h.verification <> 'disputed'",
                "SELECT json_array(h.memory_id, CAST(h.current_version AS TEXT), v.content)
                 FROM memory_heads h
                 JOIN memory_versions v
                   ON v.memory_id = h.memory_id AND v.version = h.current_version
                 WHERE h.admission = 'recallable' AND h.lifecycle = 'current'
                   AND h.verification <> 'disputed'",
                "SELECT count(*) FROM memory_fts",
                "SELECT json_array(stable_id, version, content) FROM memory_fts",
            ),
            "knowledge" => (
                "SELECT count(*)
                 FROM knowledge_heads h
                 JOIN knowledge_versions v
                   ON v.knowledge_id = h.knowledge_id AND v.version = h.current_version
                 WHERE h.admission = 'recallable' AND h.lifecycle = 'current'
                   AND h.verification <> 'disputed'",
                "SELECT json_array(h.knowledge_id, CAST(h.current_version AS TEXT), v.content)
                 FROM knowledge_heads h
                 JOIN knowledge_versions v
                   ON v.knowledge_id = h.knowledge_id AND v.version = h.current_version
                 WHERE h.admission = 'recallable' AND h.lifecycle = 'current'
                   AND h.verification <> 'disputed'",
                "SELECT count(*) FROM knowledge_fts",
                "SELECT json_array(stable_id, version, content) FROM knowledge_fts",
            ),
            _ => return Err(MemoryStoreError::InvalidInput("retrieval domain")),
        };
    let canonical = legacy_v6_search_projection_digest(
        connection,
        domain,
        canonical_count_sql,
        canonical_rows_sql,
    )?;
    let indexed = legacy_v6_search_projection_digest(
        connection,
        domain,
        indexed_count_sql,
        indexed_rows_sql,
    )?;
    if canonical != indexed {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_fts_row_mapping(connection, domain)
}

fn verify_search_projection_columns(
    connection: &Connection,
    domain: &str,
    scope_partitioned: bool,
) -> Result<(), MemoryStoreError> {
    let sql = match domain {
        "memory" => "SELECT name FROM pragma_table_info('memory_fts') ORDER BY cid",
        "knowledge" => "SELECT name FROM pragma_table_info('knowledge_fts') ORDER BY cid",
        _ => return Err(MemoryStoreError::InvalidInput("retrieval domain")),
    };
    let columns = collect_text_rows(connection, sql)?;
    let expected = if scope_partitioned {
        ["stable_id", "version", "scope_partition", "content"].as_slice()
    } else {
        ["stable_id", "version", "content"].as_slice()
    };
    if columns
        .iter()
        .map(String::as_str)
        .eq(expected.iter().copied())
    {
        Ok(())
    } else {
        Err(MemoryStoreError::IntegrityMismatch)
    }
}

fn legacy_v6_search_projection_digest(
    connection: &Connection,
    domain: &str,
    count_sql: &str,
    rows_sql: &str,
) -> Result<(u64, Sha256Digest), MemoryStoreError> {
    let row_count: i64 = connection.query_row(count_sql, [], |row| row.get(0))?;
    let row_count =
        u64::try_from(row_count).map_err(|_| MemoryStoreError::InvalidStoredValue("row count"))?;
    let mut statement = connection.prepare(rows_sql)?;
    let mut rows = statement.query([])?;
    let mut row_digests = Vec::with_capacity(
        usize::try_from(row_count)
            .map_err(|_| MemoryStoreError::InvalidStoredValue("row count"))?,
    );
    while let Some(row) = rows.next()? {
        let row: String = row.get(0)?;
        let mut row_hasher = Sha256::new();
        hash_state_field(&mut row_hasher, b"local-ai-search-projection-row-v2");
        hash_state_field(&mut row_hasher, row.as_bytes());
        row_digests.push(Sha256Digest::from_bytes(row_hasher.finalize().into()));
    }
    if u64::try_from(row_digests.len())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("row count"))?
        != row_count
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    row_digests.sort_unstable();
    let mut hasher = Sha256::new();
    hash_state_field(&mut hasher, b"local-ai-search-projection-v2");
    hash_state_field(&mut hasher, domain.as_bytes());
    hash_state_field(&mut hasher, &u128::from(row_count).to_be_bytes());
    for digest in row_digests {
        hash_state_field(&mut hasher, digest.as_bytes());
    }
    Ok((
        row_count,
        Sha256Digest::from_bytes(hasher.finalize().into()),
    ))
}

fn canonical_search_projection_digest(
    connection: &Connection,
    domain: &str,
) -> Result<(u64, Sha256Digest), MemoryStoreError> {
    let mut row_digests = Vec::new();
    match domain {
        "memory" => {
            let identities = collect_version_ids(
                connection,
                "SELECT h.memory_id, h.current_version
                 FROM memory_heads h
                 WHERE h.admission = 'recallable' AND h.lifecycle = 'current'
                   AND h.verification <> 'disputed'
                 ORDER BY h.memory_id",
            )?;
            row_digests.reserve(identities.len());
            for (stable_id, version) in identities {
                let record =
                    load_memory_version(connection, parse_memory_id(&stable_id)?, version)?;
                row_digests.push(search_projection_row_digest(
                    &stable_id,
                    &version.to_string(),
                    &fts_partition_token(&record.scope, &record.applicability)?,
                    &record.content,
                ));
            }
        }
        "knowledge" => {
            let identities = collect_version_ids(
                connection,
                "SELECT h.knowledge_id, h.current_version
                 FROM knowledge_heads h
                 WHERE h.admission = 'recallable' AND h.lifecycle = 'current'
                   AND h.verification <> 'disputed'
                 ORDER BY h.knowledge_id",
            )?;
            row_digests.reserve(identities.len());
            for (stable_id, version) in identities {
                let record =
                    load_knowledge_version(connection, parse_knowledge_id(&stable_id)?, version)?;
                row_digests.push(search_projection_row_digest(
                    &stable_id,
                    &version.to_string(),
                    &fts_partition_token(&record.scope, &record.applicability)?,
                    &record.content,
                ));
            }
        }
        _ => return Err(MemoryStoreError::InvalidInput("retrieval domain")),
    }
    finish_search_projection_digest(domain, row_digests)
}

fn search_projection_digest(
    connection: &Connection,
    domain: &str,
) -> Result<(u64, Sha256Digest), MemoryStoreError> {
    let rows_sql = match domain {
        "memory" => "SELECT stable_id, version, scope_partition, content FROM memory_fts",
        "knowledge" => "SELECT stable_id, version, scope_partition, content FROM knowledge_fts",
        _ => return Err(MemoryStoreError::InvalidInput("retrieval domain")),
    };
    let mut statement = connection.prepare(rows_sql)?;
    let mut rows = statement.query([])?;
    let mut row_digests = Vec::new();
    while let Some(row) = rows.next()? {
        let stable_id: String = row.get(0)?;
        let version: String = row.get(1)?;
        let scope_partition: String = row.get(2)?;
        let content: String = row.get(3)?;
        row_digests.push(search_projection_row_digest(
            &stable_id,
            &version,
            &scope_partition,
            &content,
        ));
    }
    finish_search_projection_digest(domain, row_digests)
}

fn search_projection_row_digest(
    stable_id: &str,
    version: &str,
    scope_partition: &str,
    content: &str,
) -> Sha256Digest {
    let mut row_hasher = Sha256::new();
    hash_state_field(&mut row_hasher, b"local-ai-search-projection-row-v3");
    hash_state_field(&mut row_hasher, stable_id.as_bytes());
    hash_state_field(&mut row_hasher, version.as_bytes());
    hash_state_field(&mut row_hasher, scope_partition.as_bytes());
    hash_state_field(&mut row_hasher, content.as_bytes());
    Sha256Digest::from_bytes(row_hasher.finalize().into())
}

fn finish_search_projection_digest(
    domain: &str,
    mut row_digests: Vec<Sha256Digest>,
) -> Result<(u64, Sha256Digest), MemoryStoreError> {
    let row_count = u64::try_from(row_digests.len())
        .map_err(|_| MemoryStoreError::InvalidStoredValue("row count"))?;
    row_digests.sort_unstable();
    let mut hasher = Sha256::new();
    hash_state_field(&mut hasher, b"local-ai-search-projection-v3");
    hash_state_field(&mut hasher, domain.as_bytes());
    hash_state_field(&mut hasher, &u128::from(row_count).to_be_bytes());
    for digest in row_digests {
        hash_state_field(&mut hasher, digest.as_bytes());
    }
    Ok((
        row_count,
        Sha256Digest::from_bytes(hasher.finalize().into()),
    ))
}

fn digest_search_projection_rebuild(
    receipt: &SearchProjectionRebuildReceipt,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "local-ai-search-projection-rebuild-v2",
        receipt.operation_id,
        receipt.occurred_at_ms,
        receipt.memory_rows,
        receipt.knowledge_rows,
        receipt.memory_before_sha256,
        receipt.knowledge_before_sha256,
        receipt.memory_after_sha256,
        receipt.knowledge_after_sha256,
    ))
}

fn insert_retrieval_audit(
    connection: &Connection,
    audit: &RetrievalAudit,
) -> Result<(), MemoryStoreError> {
    validate_retrieval_audit(audit)?;
    let angle_count = i64::try_from(audit.angles.len())
        .map_err(|_| MemoryStoreError::InvalidInput("retrieval audit angles"))?;
    let selected_count = i64::try_from(audit.selections.len())
        .map_err(|_| MemoryStoreError::InvalidInput("retrieval audit selections"))?;
    let excluded_count = i64::try_from(audit.exclusions.len())
        .map_err(|_| MemoryStoreError::InvalidInput("retrieval audit exclusions"))?;
    connection.execute(
        "INSERT INTO retrieval_audits(
             audit_id, owner_id, profile_id, project_id, conversation_id,
             task_id, branch_id, workspace_revision, applicable_at_ms,
             occurred_at_ms, angle_count, selected_count, excluded_count,
             record_json, integrity_sha256
         ) VALUES (
             ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
         )",
        params![
            audit.audit_id.to_string(),
            audit.scope.owner_id.to_string(),
            audit.scope.profile_id.map(|value| value.to_string()),
            audit.scope.project_id.map(|value| value.to_string()),
            audit.scope.conversation_id.map(|value| value.to_string()),
            audit.applicability.task_id.map(|value| value.to_string()),
            audit.applicability.branch_id.map(|value| value.to_string()),
            audit.applicability.workspace_revision,
            audit.applicable_at_ms,
            audit.occurred_at_ms,
            angle_count,
            selected_count,
            excluded_count,
            checked_json(audit)?,
            audit.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_retrieval_audit(
    connection: &Connection,
    audit_id: EventId,
) -> Result<RetrievalAudit, MemoryStoreError> {
    if !audit_id.is_v7() {
        return Err(MemoryStoreError::InvalidInput("retrieval audit identity"));
    }
    let (record_json, stored_digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256
             FROM retrieval_audits WHERE audit_id = ?1",
            [audit_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let audit: RetrievalAudit = serde_json::from_str(&record_json)?;
    let stored_digest = decode_digest(&stored_digest)?;
    if audit.audit_id != audit_id
        || audit.integrity_sha256 != stored_digest
        || digest_retrieval_audit(&audit)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    validate_retrieval_audit(&audit)?;
    verify_retrieval_audit_projection(connection, &audit, &record_json)?;
    Ok(audit)
}

#[allow(clippy::too_many_lines)] // Keep all immutable audit invariants in one verifier.
fn validate_retrieval_audit(audit: &RetrievalAudit) -> Result<(), MemoryStoreError> {
    validate_query_scope(&audit.scope)?;
    validate_claim_applicability(&audit.scope, &audit.applicability)?;
    if !audit.audit_id.is_v7()
        || audit.applicable_at_ms < 0
        || audit.occurred_at_ms < 0
        || !(audit.include_memory || audit.include_new_knowledge)
        || audit.angles.is_empty()
        || audit.angles.len() > MAX_RETRIEVAL_ANGLES
        || audit.fusion_policy.maximum_hits == 0
        || audit.fusion_policy.maximum_hits > MAX_RETRIEVAL_LIMIT
        || audit.fusion_policy.maximum_per_exact_source_id == Some(0)
        || audit.selections.len()
            > usize::try_from(audit.fusion_policy.maximum_hits)
                .map_err(|_| MemoryStoreError::IntegrityMismatch)?
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for (ordinal, angle) in audit.angles.iter().enumerate() {
        if usize::try_from(angle.query_ordinal).ok() != Some(ordinal)
            || angle.requested_limit == 0
            || angle.requested_limit > MAX_RETRIEVAL_LIMIT
            || angle.candidate_count > angle.requested_limit
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    for (merged_rank, selection) in audit.selections.iter().enumerate() {
        if usize::try_from(selection.merged_rank).ok() != Some(merged_rank) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    if audit.candidate_set_sha256
        != digest_retrieval_candidate_set(&audit.angles, &audit.selections, &audit.exclusions)?
        || audit.integrity_sha256 != digest_retrieval_audit(audit)?
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn verify_retrieval_audit_projection(
    connection: &Connection,
    audit: &RetrievalAudit,
    record_json: &str,
) -> Result<(), MemoryStoreError> {
    let matching: i64 = connection.query_row(
        "SELECT count(*) FROM retrieval_audits
         WHERE audit_id = ?1 AND owner_id = ?2
           AND profile_id IS ?3 AND project_id IS ?4 AND conversation_id IS ?5
           AND task_id IS ?6 AND branch_id IS ?7 AND workspace_revision IS ?8
           AND applicable_at_ms = ?9 AND occurred_at_ms = ?10
           AND angle_count = ?11 AND selected_count = ?12 AND excluded_count = ?13
           AND record_json = ?14 AND integrity_sha256 = ?15",
        params![
            audit.audit_id.to_string(),
            audit.scope.owner_id.to_string(),
            audit.scope.profile_id.map(|value| value.to_string()),
            audit.scope.project_id.map(|value| value.to_string()),
            audit.scope.conversation_id.map(|value| value.to_string()),
            audit.applicability.task_id.map(|value| value.to_string()),
            audit.applicability.branch_id.map(|value| value.to_string()),
            audit.applicability.workspace_revision,
            audit.applicable_at_ms,
            audit.occurred_at_ms,
            i64::try_from(audit.angles.len()).map_err(|_| MemoryStoreError::IntegrityMismatch)?,
            i64::try_from(audit.selections.len())
                .map_err(|_| MemoryStoreError::IntegrityMismatch)?,
            i64::try_from(audit.exclusions.len())
                .map_err(|_| MemoryStoreError::IntegrityMismatch)?,
            record_json,
            audit.integrity_sha256.as_bytes().as_slice(),
        ],
        |row| row.get(0),
    )?;
    if matching == 1 {
        Ok(())
    } else {
        Err(MemoryStoreError::IntegrityMismatch)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateEventPayload {
    authority: MemoryAuthority,
    integrity_sha256: Sha256Digest,
    state: MemoryState,
    version: u64,
}

struct StateEventRow {
    event_id: String,
    event_kind: String,
    occurred_at_ms: i64,
    payload_json: String,
}

fn verify_memory_state_projection(
    connection: &Connection,
    versions: &[(String, u64)],
) -> Result<(), MemoryStoreError> {
    let mut finals = BTreeMap::new();
    for (stable_id, version) in versions {
        let record = load_memory_version(connection, parse_memory_id(stable_id)?, *version)?;
        let events = state_events(connection, "memory", stable_id, *version)?;
        let initial_event_kind = memory_initial_event_kind(connection, &record, &events)?;
        if matches!(
            initial_event_kind,
            "memory.sources-reduced" | "memory.sources-rebound"
        ) && finals.get(&(stable_id.clone(), version.saturating_sub(1))) != Some(&record.state)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let final_state = verify_state_event_chain(
            &events,
            record.authority,
            record.integrity_sha256,
            record.version,
            record.state,
            initial_event_kind,
            memory_state_event_kind,
        )?;
        finals.insert((stable_id.clone(), *version), final_state);
    }
    verify_heads(connection, "memory", versions, &finals)
}

fn verify_knowledge_state_projection(
    connection: &Connection,
    versions: &[(String, u64)],
) -> Result<(), MemoryStoreError> {
    let mut finals = BTreeMap::new();
    for (stable_id, version) in versions {
        let record = load_knowledge_version(connection, parse_knowledge_id(stable_id)?, *version)?;
        let events = state_events(connection, "knowledge", stable_id, *version)?;
        let initial_event_kind = knowledge_initial_event_kind(connection, &record, &events)?;
        if initial_event_kind == "knowledge.sources-reduced"
            && finals.get(&(stable_id.clone(), version.saturating_sub(1))) != Some(&record.state)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let final_state = verify_state_event_chain(
            &events,
            record.authority,
            record.integrity_sha256,
            record.version,
            record.state,
            initial_event_kind,
            knowledge_state_event_kind,
        )?;
        finals.insert((stable_id.clone(), *version), final_state);
    }
    verify_heads(connection, "knowledge", versions, &finals)
}

fn state_events(
    connection: &Connection,
    domain: &str,
    stable_id: &str,
    version: u64,
) -> Result<Vec<StateEventRow>, MemoryStoreError> {
    let sql = match domain {
        "memory" => {
            "SELECT event_id, event_kind, occurred_at_ms, payload_json
             FROM memory_events WHERE memory_id = ?1 AND version = ?2 ORDER BY event_seq"
        }
        "knowledge" => {
            "SELECT event_id, event_kind, occurred_at_ms, payload_json
             FROM knowledge_events WHERE knowledge_id = ?1 AND version = ?2 ORDER BY event_seq"
        }
        _ => return Err(MemoryStoreError::InvalidInput("state-event domain")),
    };
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map(params![stable_id, u64_to_i64(version)?], |row| {
        Ok(StateEventRow {
            event_id: row.get(0)?,
            event_kind: row.get(1)?,
            occurred_at_ms: row.get(2)?,
            payload_json: row.get(3)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(MemoryStoreError::from)
}

fn verify_state_event_chain(
    events: &[StateEventRow],
    authority: MemoryAuthority,
    digest: Sha256Digest,
    version: u64,
    initial_state: MemoryState,
    initial_event_kind: &'static str,
    transition_event_kind: fn(MemoryState, MemoryState) -> &'static str,
) -> Result<MemoryState, MemoryStoreError> {
    let Some(first) = events.first() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let mut state = initial_state;
    for (index, event) in events.iter().enumerate() {
        let event_id = Uuid::parse_str(&event.event_id)
            .map(EventId::from_uuid)
            .map_err(|_| MemoryStoreError::IntegrityMismatch)?;
        let payload: StateEventPayload = serde_json::from_str(&event.payload_json)?;
        let expected_kind = if index == 0 {
            initial_event_kind
        } else {
            transition_event_kind(state, payload.state)
        };
        if !event_id.is_v7()
            || event.occurred_at_ms < 0
            || event.event_kind != expected_kind
            || payload.authority != authority
            || payload.integrity_sha256 != digest
            || payload.version != version
            || index == 0 && payload.state != initial_state
            || index > 0 && !valid_state_transition(state, payload.state)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        state = payload.state;
    }
    if first.event_kind != initial_event_kind {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(state)
}

fn initial_memory_event_kind(record: &MemoryRecord) -> Result<&'static str, MemoryStoreError> {
    match (record.authority, record.state) {
        (MemoryAuthority::ModelProposal, MemoryState::MODEL_CANDIDATE) => Ok("memory.proposed"),
        (MemoryAuthority::OwnerExplicit, MemoryState::OWNER_APPROVED) => Ok("memory.remembered"),
        (MemoryAuthority::OwnerCorrection, MemoryState::OWNER_APPROVED) => Ok("memory.corrected"),
        (MemoryAuthority::ControllerObserved, MemoryState::CONTROLLER_VERIFIED) => {
            Ok("memory.controller-observed")
        }
        _ => Err(MemoryStoreError::IntegrityMismatch),
    }
}

fn memory_initial_event_kind(
    connection: &Connection,
    record: &MemoryRecord,
    events: &[StateEventRow],
) -> Result<&'static str, MemoryStoreError> {
    match events.first().map(|event| event.event_kind.as_str()) {
        Some("memory.sources-reduced") => {
            verify_memory_source_reduction(connection, record, events[0].occurred_at_ms)?;
            Ok("memory.sources-reduced")
        }
        Some("memory.sources-rebound") => {
            verify_memory_source_rebound(connection, record, events[0].occurred_at_ms)?;
            Ok("memory.sources-rebound")
        }
        _ => initial_memory_event_kind(record),
    }
}

fn knowledge_initial_event_kind(
    connection: &Connection,
    record: &KnowledgeRecord,
    events: &[StateEventRow],
) -> Result<&'static str, MemoryStoreError> {
    if events
        .first()
        .is_some_and(|event| event.event_kind == "knowledge.sources-reduced")
    {
        verify_knowledge_source_reduction(connection, record, events[0].occurred_at_ms)?;
        Ok("knowledge.sources-reduced")
    } else {
        Ok("knowledge.proposed")
    }
}

fn verify_memory_source_reduction(
    connection: &Connection,
    record: &MemoryRecord,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let prior_version = record
        .version
        .checked_sub(1)
        .filter(|version| *version > 0)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let prior = load_memory_version(connection, record.memory_id, prior_version)?;
    if prior.scope_kind != record.scope_kind
        || prior.scope != record.scope
        || prior.applicability != record.applicability
        || prior.kind != record.kind
        || prior.content != record.content
        || prior.provenance != record.provenance
        || prior.authority != record.authority
        || prior.created_at_ms != record.created_at_ms
        || prior.observed_at_ms != record.observed_at_ms
        || prior.valid_from_ms != record.valid_from_ms
        || prior.valid_until_ms != record.valid_until_ms
        || prior.retention != record.retention
        || prior.supersedes != record.supersedes
        || prior.corrects != record.corrects
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_reduced_source_set(
        connection,
        record.scope.owner_id,
        &prior.sources,
        &record.sources,
        occurred_at_ms,
    )
}

fn verify_memory_source_rebound(
    connection: &Connection,
    record: &MemoryRecord,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let prior_version = record
        .version
        .checked_sub(1)
        .filter(|version| *version > 0)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let prior = load_memory_version(connection, record.memory_id, prior_version)?;
    if record.authority != MemoryAuthority::ModelProposal
        || !memory_metadata_matches(&prior, record)
        || record.sources.is_empty()
        || record.sources == prior.sources
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let removed = prior
        .sources
        .iter()
        .filter(|source| !record.sources.contains(source))
        .collect::<Vec<_>>();
    let added = record
        .sources
        .iter()
        .filter(|source| !prior.sources.contains(source))
        .collect::<Vec<_>>();
    if removed.is_empty() || added.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for source in removed {
        if !source_has_deletion_tombstone_at(
            connection,
            record.scope.owner_id,
            source,
            occurred_at_ms,
        )? {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    for source in &record.sources {
        if source_was_deleted_by(connection, record.scope.owner_id, source, occurred_at_ms)? {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    for source in added {
        if !model_memory_source_has_observation(connection, record, source)? {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn memory_metadata_matches(prior: &MemoryRecord, current: &MemoryRecord) -> bool {
    prior.scope_kind == current.scope_kind
        && prior.scope == current.scope
        && prior.applicability == current.applicability
        && prior.kind == current.kind
        && prior.content == current.content
        && prior.provenance == current.provenance
        && prior.authority == current.authority
        && prior.created_at_ms == current.created_at_ms
        && prior.observed_at_ms == current.observed_at_ms
        && prior.valid_from_ms == current.valid_from_ms
        && prior.valid_until_ms == current.valid_until_ms
        && prior.retention == current.retention
        && prior.supersedes == current.supersedes
        && prior.corrects == current.corrects
}

fn model_memory_source_has_observation(
    connection: &Connection,
    record: &MemoryRecord,
    expected_source: &RecordSource,
) -> Result<bool, MemoryStoreError> {
    let claim_digest = normalized_claim_digest(&record.content)?;
    let mut statement = connection.prepare(
        "SELECT o.record_json, o.integrity_sha256
         FROM topic_observations o
         JOIN memory_topics t ON t.topic_id = o.topic_id
         WHERE t.current_memory_id = ?1 OR t.pending_memory_id = ?1
         ORDER BY o.observation_seq",
    )?;
    let rows = statement
        .query_map([record.memory_id.to_string()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    for (record_json, stored_digest) in rows {
        let observation: TopicObservationRecord = serde_json::from_str(&record_json)?;
        let stored_digest = decode_digest(&stored_digest)?;
        if observation.integrity_sha256 != stored_digest
            || digest_topic_observation(&observation)? != stored_digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        if observation.normalized_content_sha256 == claim_digest
            && observation.sources.contains(expected_source)
        {
            verify_curated_support_source(
                connection,
                record.scope.owner_id,
                &observation,
                expected_source,
            )?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn source_has_deletion_tombstone_at(
    connection: &Connection,
    owner_id: OwnerId,
    source: &RecordSource,
    occurred_at_ms: i64,
) -> Result<bool, MemoryStoreError> {
    connection
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM source_deletion_tombstones
                WHERE owner_id = ?1 AND source_type = ?2 AND source_id = ?3
                  AND source_sha256 = ?4 AND occurred_at_ms = ?5
             )",
            params![
                owner_id.to_string(),
                encode_source_type(source.source_type),
                source.source_id,
                source.source_sha256.as_bytes().as_slice(),
                occurred_at_ms,
            ],
            |row| row.get(0),
        )
        .map_err(MemoryStoreError::from)
}

fn source_was_deleted_by(
    connection: &Connection,
    owner_id: OwnerId,
    source: &RecordSource,
    occurred_at_ms: i64,
) -> Result<bool, MemoryStoreError> {
    connection
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM source_deletion_tombstones
                WHERE owner_id = ?1 AND source_type = ?2 AND source_id = ?3
                  AND source_sha256 = ?4 AND occurred_at_ms <= ?5
             )",
            params![
                owner_id.to_string(),
                encode_source_type(source.source_type),
                source.source_id,
                source.source_sha256.as_bytes().as_slice(),
                occurred_at_ms,
            ],
            |row| row.get(0),
        )
        .map_err(MemoryStoreError::from)
}

fn verify_knowledge_source_reduction(
    connection: &Connection,
    record: &KnowledgeRecord,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let prior_version = record
        .version
        .checked_sub(1)
        .filter(|version| *version > 0)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let prior = load_knowledge_version(connection, record.knowledge_id, prior_version)?;
    if prior.scope != record.scope
        || prior.applicability != record.applicability
        || prior.kind != record.kind
        || prior.content != record.content
        || prior.provenance != record.provenance
        || prior.authority != record.authority
        || prior.created_at_ms != record.created_at_ms
        || prior.observed_at_ms != record.observed_at_ms
        || prior.valid_from_ms != record.valid_from_ms
        || prior.valid_until_ms != record.valid_until_ms
        || prior.retention != record.retention
        || prior.supersedes != record.supersedes
        || prior.corrects != record.corrects
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_reduced_source_set(
        connection,
        record.scope.owner_id,
        &prior.sources,
        &record.sources,
        occurred_at_ms,
    )
}

fn verify_reduced_source_set(
    connection: &Connection,
    owner_id: OwnerId,
    prior: &[RecordSource],
    current: &[RecordSource],
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    if current.is_empty()
        || current.len() >= prior.len()
        || current.iter().any(|source| !prior.contains(source))
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let removed = prior
        .iter()
        .filter(|source| !current.contains(source))
        .collect::<Vec<_>>();
    if removed.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for source in removed {
        let tombstone_exists: bool = connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM source_deletion_tombstones
                WHERE owner_id = ?1 AND source_type = ?2 AND source_id = ?3
                  AND source_sha256 = ?4 AND occurred_at_ms = ?5
             )",
            params![
                owner_id.to_string(),
                encode_source_type(source.source_type),
                source.source_id,
                source.source_sha256.as_bytes().as_slice(),
                occurred_at_ms,
            ],
            |row| row.get(0),
        )?;
        if !tombstone_exists {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn verify_heads(
    connection: &Connection,
    domain: &str,
    versions: &[(String, u64)],
    finals: &BTreeMap<(String, u64), MemoryState>,
) -> Result<(), MemoryStoreError> {
    let sql = match domain {
        "memory" => {
            "SELECT memory_id, current_version, admission, verification, lifecycle
             FROM memory_heads ORDER BY memory_id"
        }
        "knowledge" => {
            "SELECT knowledge_id, current_version, admission, verification, lifecycle
             FROM knowledge_heads ORDER BY knowledge_id"
        }
        _ => return Err(MemoryStoreError::InvalidInput("state-head domain")),
    };
    let mut statement = connection.prepare(sql)?;
    let heads = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                i64_to_u64(row.get(1)?, "head version")?,
                MemoryState {
                    admission: decode_admission(&row.get::<_, String>(2)?)?,
                    verification: decode_verification(&row.get::<_, String>(3)?)?,
                    lifecycle: decode_lifecycle(&row.get::<_, String>(4)?)?,
                },
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut maximum_versions = BTreeMap::<&str, u64>::new();
    for (stable_id, version) in versions {
        maximum_versions
            .entry(stable_id)
            .and_modify(|current| *current = (*current).max(*version))
            .or_insert(*version);
    }
    if heads.len() != maximum_versions.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for (stable_id, head_version, head_state) in heads {
        let maximum_version = maximum_versions
            .get(stable_id.as_str())
            .copied()
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if head_version != maximum_version
            || finals.get(&(stable_id, head_version)) != Some(&head_state)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRecord> {
    let message_id = row.get::<_, String>(1)?;
    let conversation_id = row.get::<_, String>(2)?;
    let branch_id = row.get::<_, String>(3)?;
    let parent_message_id = row.get::<_, Option<String>>(7)?;
    let retry_of_message_id = row.get::<_, Option<String>>(8)?;
    let edit_of_message_id = row.get::<_, Option<String>>(9)?;
    Ok(MessageRecord {
        seq: sql_i64_to_u64(row.get(0)?, 0, "message seq")?,
        message_id: sql_message_id(&message_id, 1)?,
        conversation_id: sql_conversation_id(&conversation_id, 2)?,
        branch_id: sql_branch_id(&branch_id, 3)?,
        role: sql_message_role(&row.get::<_, String>(4)?, 4)?,
        content: row.get(5)?,
        occurred_at_ms: row.get(6)?,
        parent_message_id: parent_message_id
            .as_deref()
            .map(|value| sql_message_id(value, 7))
            .transpose()?,
        retry_of_message_id: retry_of_message_id
            .as_deref()
            .map(|value| sql_message_id(value, 8))
            .transpose()?,
        edit_of_message_id: edit_of_message_id
            .as_deref()
            .map(|value| sql_message_id(value, 9))
            .transpose()?,
        integrity_sha256: sql_digest(row.get(10)?, 10)?,
    })
}

fn bool_to_i64(value: bool) -> i64 {
    i64::from(value)
}

fn u64_to_i64(value: u64) -> Result<i64, MemoryStoreError> {
    i64::try_from(value).map_err(|_| MemoryStoreError::InvalidInput("integer overflow"))
}

fn i64_to_u64(value: i64, name: &'static str) -> rusqlite::Result<u64> {
    sql_i64_to_u64(value, 0, name)
}

fn sql_i64_to_u64(value: i64, index: usize, name: &'static str) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| sql_conversion(index, name))
}

fn decode_digest(bytes: &[u8]) -> Result<Sha256Digest, MemoryStoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| MemoryStoreError::InvalidStoredValue("SHA-256"))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

fn sql_digest(bytes: Vec<u8>, index: usize) -> rusqlite::Result<Sha256Digest> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| sql_conversion(index, "SHA-256"))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

fn parse_message_id(value: &str) -> Result<MessageId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(MessageId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidInput("source message ID"))
}

fn parse_attachment_id(value: &str) -> Result<AttachmentId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(AttachmentId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("turn attachment ID"))
}

fn parse_compaction_id(value: &str) -> Result<CompactionId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(CompactionId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("compaction ID"))
}

fn parse_capsule_id(value: &str) -> Result<CapsuleId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(CapsuleId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("capsule ID"))
}

fn parse_working_context_artifact_id(
    value: &str,
) -> Result<WorkingContextArtifactId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(WorkingContextArtifactId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("working-context artifact ID"))
}

fn parse_inbox_entry_id(value: &str) -> Result<InboxEntryId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(InboxEntryId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("inbox entry ID"))
}

fn parse_memory_id(value: &str) -> Result<MemoryId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(MemoryId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("memory ID"))
}

fn parse_memory_topic_id(value: &str) -> Result<MemoryTopicId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(MemoryTopicId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("memory topic ID"))
}

fn parse_knowledge_id(value: &str) -> Result<KnowledgeId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(KnowledgeId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("knowledge ID"))
}

fn parse_disposition_id(value: &str) -> Result<local_ai_core::DispositionId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(local_ai_core::DispositionId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("disposition ID"))
}

fn parse_owner_id(value: &str) -> Result<OwnerId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(OwnerId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("owner ID"))
}

fn parse_profile_id(value: &str) -> Result<ProfileId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(ProfileId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("profile ID"))
}

fn parse_project_id(value: &str) -> Result<ProjectId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(ProjectId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("project ID"))
}

fn parse_conversation_id(value: &str) -> Result<ConversationId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(ConversationId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("conversation ID"))
}

fn parse_curation_lease_id(value: &str) -> Result<CurationLeaseId, MemoryStoreError> {
    Uuid::parse_str(value)
        .map(CurationLeaseId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("curation lease ID"))
}

fn parse_event_id(value: &str) -> Result<EventId, MemoryStoreError> {
    let event_id = Uuid::parse_str(value)
        .map(EventId::from_uuid)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("event ID"))?;
    if !event_id.is_v7() {
        return Err(MemoryStoreError::InvalidStoredValue("event ID"));
    }
    Ok(event_id)
}

fn sql_message_id(value: &str, index: usize) -> rusqlite::Result<MessageId> {
    Uuid::parse_str(value)
        .map(MessageId::from_uuid)
        .map_err(|_| sql_conversion(index, "message ID"))
}

fn sql_conversation_id(value: &str, index: usize) -> rusqlite::Result<ConversationId> {
    Uuid::parse_str(value)
        .map(ConversationId::from_uuid)
        .map_err(|_| sql_conversion(index, "conversation ID"))
}

fn sql_branch_id(value: &str, index: usize) -> rusqlite::Result<BranchId> {
    Uuid::parse_str(value)
        .map(BranchId::from_uuid)
        .map_err(|_| sql_conversion(index, "branch ID"))
}

fn sql_conversion(index: usize, name: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        index,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, name)),
    )
}

const fn encode_memory_scope(value: MemoryScope) -> &'static str {
    match value {
        MemoryScope::Conversation => "conversation",
        MemoryScope::Task => "task",
        MemoryScope::Project => "project",
        MemoryScope::Profile => "profile",
        MemoryScope::OwnerGlobal => "owner_global",
    }
}

const fn encode_memory_kind(value: MemoryKind) -> &'static str {
    match value {
        MemoryKind::Preference => "preference",
        MemoryKind::Fact => "fact",
        MemoryKind::Decision => "decision",
        MemoryKind::Constraint => "constraint",
        MemoryKind::Procedure => "procedure",
        MemoryKind::Hypothesis => "hypothesis",
    }
}

const fn encode_retrieval_memory_plane(value: MemoryPlane) -> &'static str {
    match value {
        MemoryPlane::Conversation => "conversation",
        MemoryPlane::OwnerProfile => "owner_profile",
        MemoryPlane::Project => "project",
        MemoryPlane::Experience => "experience",
        MemoryPlane::Procedure => "procedure",
        MemoryPlane::ControllerTask
        | MemoryPlane::Working
        | MemoryPlane::Continuation
        | MemoryPlane::NewKnowledge
        | MemoryPlane::RawSource => "invalid",
    }
}

const fn encode_memory_authority(value: MemoryAuthority) -> &'static str {
    match value {
        MemoryAuthority::OwnerExplicit => "owner_explicit",
        MemoryAuthority::OwnerCorrection => "owner_correction",
        MemoryAuthority::ControllerObserved => "controller_observed",
        MemoryAuthority::ModelProposal => "model_proposal",
        MemoryAuthority::ExternalUntrusted => "external_untrusted",
    }
}

const fn encode_lifecycle(value: MemoryLifecycle) -> &'static str {
    match value {
        MemoryLifecycle::Current => "current",
        MemoryLifecycle::Superseded => "superseded",
        MemoryLifecycle::Rejected => "rejected",
        MemoryLifecycle::Expired => "expired",
        MemoryLifecycle::Deleted => "deleted",
    }
}

fn decode_lifecycle(value: &str) -> rusqlite::Result<MemoryLifecycle> {
    match value {
        "current" => Ok(MemoryLifecycle::Current),
        "superseded" => Ok(MemoryLifecycle::Superseded),
        "rejected" => Ok(MemoryLifecycle::Rejected),
        "expired" => Ok(MemoryLifecycle::Expired),
        "deleted" => Ok(MemoryLifecycle::Deleted),
        _ => Err(sql_conversion(1, "memory lifecycle")),
    }
}

const fn encode_admission(value: MemoryAdmission) -> &'static str {
    match value {
        MemoryAdmission::Candidate => "candidate",
        MemoryAdmission::Recallable => "recallable",
    }
}

fn decode_admission(value: &str) -> rusqlite::Result<MemoryAdmission> {
    match value {
        "candidate" => Ok(MemoryAdmission::Candidate),
        "recallable" => Ok(MemoryAdmission::Recallable),
        _ => Err(sql_conversion(1, "memory admission")),
    }
}

const fn encode_verification(value: MemoryVerification) -> &'static str {
    match value {
        MemoryVerification::Hypothesis => "hypothesis",
        MemoryVerification::Unverified => "unverified",
        MemoryVerification::Verified => "verified",
        MemoryVerification::OwnerApproved => "owner_approved",
        MemoryVerification::Disputed => "disputed",
    }
}

fn decode_verification(value: &str) -> rusqlite::Result<MemoryVerification> {
    match value {
        "hypothesis" => Ok(MemoryVerification::Hypothesis),
        "unverified" => Ok(MemoryVerification::Unverified),
        "verified" => Ok(MemoryVerification::Verified),
        "owner_approved" => Ok(MemoryVerification::OwnerApproved),
        "disputed" => Ok(MemoryVerification::Disputed),
        _ => Err(sql_conversion(2, "memory verification")),
    }
}

const fn encode_source_type(value: SourceType) -> &'static str {
    match value {
        SourceType::OwnerMessage => "owner_message",
        SourceType::ModelProposal => "model_proposal",
        SourceType::ControllerEvidence => "controller_evidence",
        SourceType::ToolEvidence => "tool_evidence",
        SourceType::WebSnapshot => "web_snapshot",
        SourceType::DocumentAttachment => "document_attachment",
    }
}

fn decode_source_type(value: &str, index: usize) -> rusqlite::Result<SourceType> {
    match value {
        "owner_message" => Ok(SourceType::OwnerMessage),
        "model_proposal" => Ok(SourceType::ModelProposal),
        "controller_evidence" => Ok(SourceType::ControllerEvidence),
        "tool_evidence" => Ok(SourceType::ToolEvidence),
        "web_snapshot" => Ok(SourceType::WebSnapshot),
        "document_attachment" => Ok(SourceType::DocumentAttachment),
        _ => Err(sql_conversion(index, "source type")),
    }
}

const fn encode_external_context_kind(value: ExternalContextKind) -> &'static str {
    match value {
        ExternalContextKind::Web => "web",
        ExternalContextKind::Mcp => "mcp",
        ExternalContextKind::Browser => "browser",
        ExternalContextKind::Attachment => "attachment",
        ExternalContextKind::ImportedDocument => "imported_document",
    }
}

fn decode_external_context_kind(value: &str) -> Result<ExternalContextKind, MemoryStoreError> {
    match value {
        "web" => Ok(ExternalContextKind::Web),
        "mcp" => Ok(ExternalContextKind::Mcp),
        "browser" => Ok(ExternalContextKind::Browser),
        "attachment" => Ok(ExternalContextKind::Attachment),
        "imported_document" => Ok(ExternalContextKind::ImportedDocument),
        _ => Err(MemoryStoreError::InvalidStoredValue(
            "external context kind",
        )),
    }
}

fn source_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RecordSource> {
    Ok(RecordSource {
        source_type: decode_source_type(&row.get::<_, String>(0)?, 0)?,
        source_id: row.get(1)?,
        source_sha256: sql_digest(row.get(2)?, 2)?,
        provenance: row.get(3)?,
    })
}

const fn encode_message_role(value: MessageRole) -> &'static str {
    match value {
        MessageRole::Owner => "owner",
        MessageRole::Assistant => "assistant",
        MessageRole::Tool => "tool",
        MessageRole::Controller => "controller",
    }
}

fn sql_message_role(value: &str, index: usize) -> rusqlite::Result<MessageRole> {
    match value {
        "owner" => Ok(MessageRole::Owner),
        "assistant" => Ok(MessageRole::Assistant),
        "tool" => Ok(MessageRole::Tool),
        "controller" => Ok(MessageRole::Controller),
        _ => Err(sql_conversion(index, "message role")),
    }
}

const fn encode_disposition(value: DispositionKind) -> &'static str {
    match value {
        DispositionKind::AnswerOnly => "answer_only",
        DispositionKind::AmendActive => "amend_active",
        DispositionKind::ReplaceActive => "replace_active",
        DispositionKind::RetainLater => "retain_later",
        DispositionKind::Control => "control",
    }
}

fn state_event_suffix(from: MemoryState, to: MemoryState) -> &'static str {
    match to.lifecycle {
        MemoryLifecycle::Superseded => "superseded",
        MemoryLifecycle::Rejected => "rejected",
        MemoryLifecycle::Expired => "expired",
        MemoryLifecycle::Deleted => "deleted",
        MemoryLifecycle::Current if to.verification == MemoryVerification::Disputed => "disputed",
        MemoryLifecycle::Current if !from.is_recallable() && to.is_recallable() => "approved",
        MemoryLifecycle::Current => "state-changed",
    }
}

fn memory_state_event_kind(from: MemoryState, to: MemoryState) -> &'static str {
    match state_event_suffix(from, to) {
        "superseded" => "memory.superseded",
        "rejected" => "memory.rejected",
        "expired" => "memory.expired",
        "deleted" => "memory.deleted",
        "disputed" => "memory.disputed",
        "approved" => "memory.approved",
        _ => "memory.state-changed",
    }
}

fn knowledge_state_event_kind(from: MemoryState, to: MemoryState) -> &'static str {
    match state_event_suffix(from, to) {
        "superseded" => "knowledge.superseded",
        "rejected" => "knowledge.rejected",
        "expired" => "knowledge.expired",
        "deleted" => "knowledge.deleted",
        "disputed" => "knowledge.disputed",
        "approved" => "knowledge.approved",
        _ => "knowledge.state-changed",
    }
}

fn prepare_private_database(path: &Path) -> Result<(), MemoryStoreError> {
    let parent = path
        .parent()
        .ok_or_else(|| MemoryStoreError::InvalidPath(path.to_owned()))?;
    if !parent.is_dir() {
        return Err(MemoryStoreError::InvalidPath(path.to_owned()));
    }
    if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(MemoryStoreError::InvalidPath(path.to_owned()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(MemoryStoreError::UnsafePermissions(path.to_owned()));
            }
        }
        return Ok(());
    }
    // Use the existing native private-file primitive on both desktops. Unix
    // keeps 0600; Windows receives an owner-only DACL before the first write.
    local_ai_host::private_fs::create_file(path, false)?.sync_all()?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), MemoryStoreError> {
    local_ai_host::private_fs::sync_directory(path)?;
    Ok(())
}

fn configure_secure_deletion(connection: &Connection) -> Result<(), MemoryStoreError> {
    connection.pragma_update(None, "secure_delete", true)?;
    connection.execute(
        "INSERT INTO memory_fts(memory_fts, rank) VALUES('secure-delete', 1)",
        [],
    )?;
    connection.execute(
        "INSERT INTO knowledge_fts(knowledge_fts, rank) VALUES('secure-delete', 1)",
        [],
    )?;
    let settings = secure_deletion_settings(connection)?;
    if settings == (true, true, true) {
        Ok(())
    } else {
        Err(MemoryStoreError::IntegrityMismatch)
    }
}

fn secure_deletion_settings(
    connection: &Connection,
) -> Result<(bool, bool, bool), MemoryStoreError> {
    let secure_delete: i64 =
        connection.pragma_query_value(None, "secure_delete", |row| row.get(0))?;
    let memory_fts: i64 = connection.query_row(
        "SELECT v FROM memory_fts_config WHERE k = 'secure-delete'",
        [],
        |row| row.get(0),
    )?;
    let knowledge_fts: i64 = connection.query_row(
        "SELECT v FROM knowledge_fts_config WHERE k = 'secure-delete'",
        [],
        |row| row.get(0),
    )?;
    Ok((secure_delete == 1, memory_fts == 1, knowledge_fts == 1))
}

fn migrate_scope_partitioned_fts(
    connection: &mut Connection,
    migration_time_ms: i64,
) -> Result<(), MemoryStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    verify_legacy_v6_fts_projection(&transaction, "memory")?;
    verify_legacy_v6_fts_projection(&transaction, "knowledge")?;
    transaction.execute_batch(MIGRATION_7)?;
    rebuild_search_projection_rows(&transaction)?;
    verify_fts_projection(&transaction, "memory")?;
    verify_fts_projection(&transaction, "knowledge")?;
    transaction.execute(
        "INSERT INTO schema_migrations(version, name, applied_at_ms)
         VALUES (7, 'scope-partitioned-fts', ?1)",
        [migration_time_ms],
    )?;
    transaction.pragma_update(None, "user_version", 7)?;
    transaction.commit()?;
    Ok(())
}

fn migrate_persistent_repair_lineage(
    connection: &mut Connection,
    migration_time_ms: i64,
) -> Result<(), MemoryStoreError> {
    let preexisting_violations = {
        let mut statement = connection.prepare("PRAGMA foreign_key_check")?;
        statement.query_map([], |_| Ok(()))?.count()
    };
    if preexisting_violations != 0 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }

    // SQLite cannot relax a table CHECK constraint in place. Disable foreign
    // key enforcement only around one immediate, crash-atomic table rebuild;
    // immutable record JSON and digests are copied byte-for-byte.
    connection.pragma_update(None, "foreign_keys", "OFF")?;
    let migration = (|| -> Result<(), MemoryStoreError> {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_18)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (18, 'persistent-unbounded-repair-lineage', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 18)?;
        transaction.commit()?;
        Ok(())
    })();
    let restore = connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(MemoryStoreError::from);
    restore?;
    migration?;

    let remaining_violations = {
        let mut statement = connection.prepare("PRAGMA foreign_key_check")?;
        statement.query_map([], |_| Ok(()))?.count()
    };
    if remaining_violations != 0 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn migrate_multi_action_node_attempts(
    connection: &mut Connection,
    migration_time_ms: i64,
) -> Result<(), MemoryStoreError> {
    let preexisting_violations = {
        let mut statement = connection.prepare("PRAGMA foreign_key_check")?;
        statement.query_map([], |_| Ok(()))?.count()
    };
    if preexisting_violations != 0 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }

    connection.pragma_update(None, "foreign_keys", "OFF")?;
    let migration = (|| -> Result<(), MemoryStoreError> {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_22)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (22, 'multi-action-plan-node-attempts', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 22)?;
        transaction.commit()?;
        Ok(())
    })();
    let restore = connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(MemoryStoreError::from);
    restore?;
    migration?;

    let remaining_violations = {
        let mut statement = connection.prepare("PRAGMA foreign_key_check")?;
        statement.query_map([], |_| Ok(()))?.count()
    };
    if remaining_violations != 0 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn migrate_stage_issue_sources(
    connection: &mut Connection,
    migration_time_ms: i64,
) -> Result<(), MemoryStoreError> {
    let preexisting_violations = {
        let mut statement = connection.prepare("PRAGMA foreign_key_check")?;
        statement.query_map([], |_| Ok(()))?.count()
    };
    if preexisting_violations != 0 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }

    connection.pragma_update(None, "foreign_keys", "OFF")?;
    let migration = (|| -> Result<(), MemoryStoreError> {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_27)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (27, 'implementation-stage-issue-findings', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 27)?;
        transaction.commit()?;
        Ok(())
    })();
    let restore = connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(MemoryStoreError::from);
    restore?;
    migration?;

    let remaining_violations = {
        let mut statement = connection.prepare("PRAGMA foreign_key_check")?;
        statement.query_map([], |_| Ok(()))?.count()
    };
    if remaining_violations != 0 {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // Historical migrations stay in explicit version order.
fn apply_migrations(
    connection: &mut Connection,
    migration_time_ms: i64,
) -> Result<(), MemoryStoreError> {
    let mut current: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if current > SCHEMA_VERSION {
        return Err(MemoryStoreError::NewerSchema { current });
    }
    if current == 0 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_1)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (1, 'stage5-memory-context', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 1)?;
        transaction.commit()?;
        current = 1;
    }
    if current == 1 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_2)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (2, 'typed-compaction-working-context', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 2)?;
        transaction.commit()?;
        current = 2;
    }
    if current == 2 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_3)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (3, 'retrieval-audit', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 3)?;
        transaction.commit()?;
        current = 3;
    }
    if current == 3 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_4)?;
        let owner_ids = collect_text_rows(
            &transaction,
            "SELECT DISTINCT owner_id FROM memory_controls ORDER BY owner_id",
        )?;
        for owner_id in owner_ids {
            ensure_storage_quota(&transaction, parse_owner_id(&owner_id)?, migration_time_ms)?;
        }
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (4, 'owner-memory-storage-quota', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 4)?;
        transaction.commit()?;
        current = 4;
    }
    if current == 4 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_5)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (5, 'conversation-deletion-tombstone', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 5)?;
        transaction.commit()?;
        current = 5;
    }
    if current == 5 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_6)?;
        verify_legacy_v6_fts_projection(&transaction, "memory")?;
        verify_legacy_v6_fts_projection(&transaction, "knowledge")?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (6, 'indexed-fts-row-identity', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 6)?;
        transaction.commit()?;
        current = 6;
    }
    if current == 6 {
        migrate_scope_partitioned_fts(connection, migration_time_ms)?;
        current = 7;
    }
    if current == 7 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_8)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (8, 'durable-goals-and-plans', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 8)?;
        transaction.commit()?;
        current = 8;
    }
    if current == 8 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_9)?;
        crate::coordination::backfill_plan_node_heads(&transaction)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (9, 'durable-plan-node-state', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 9)?;
        transaction.commit()?;
        current = 9;
    }
    if current == 9 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_10)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (10, 'durable-worker-leases-and-checkpoints', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 10)?;
        transaction.commit()?;
        current = 10;
    }
    if current == 10 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_11)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (11, 'model-turn-scheduler-and-notifications', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 11)?;
        transaction.commit()?;
        current = 11;
    }
    if current == 11 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_12)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (12, 'plan-bound-action-attempts', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 12)?;
        transaction.commit()?;
        current = 12;
    }
    if current == 12 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_13)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (13, 'durable-precompletion-audit-and-repair-budget', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 13)?;
        transaction.commit()?;
        current = 13;
    }
    if current == 13 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_14)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (14, 'content-addressed-turn-attachments', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 14)?;
        transaction.commit()?;
        current = 14;
    }
    if current == 14 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_15)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (15, 'durable-resource-pressure-dispatch', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 15)?;
        transaction.commit()?;
        current = 15;
    }
    if current == 15 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_16)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (16, 'durable-sliced-audit-generation-turns', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 16)?;
        transaction.commit()?;
        current = 16;
    }
    if current == 16 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_17)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (17, 'persistent-goal-causal-replans', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 17)?;
        transaction.commit()?;
        current = 17;
    }
    if current == 17 {
        migrate_persistent_repair_lineage(connection, migration_time_ms)?;
        current = 18;
    }
    if current == 18 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_19)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (19, 'atomic-model-turn-input-bindings', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 19)?;
        transaction.commit()?;
        current = 19;
    }
    if current == 19 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_20)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (20, 'atomic-model-turn-dispatch-bindings', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 20)?;
        transaction.commit()?;
        current = 20;
    }
    if current == 20 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_21)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (21, 'immutable-model-turn-terminal-results', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 21)?;
        transaction.commit()?;
        current = 21;
    }
    if current == 21 {
        migrate_multi_action_node_attempts(connection, migration_time_ms)?;
        current = 22;
    }
    if current == 22 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_23)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (23, 'nested-model-turn-lineage', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 23)?;
        transaction.commit()?;
        current = 23;
    }
    if current == 23 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_24)?;
        crate::delivery::backfill_delivery_profiles(&transaction)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (24, 'durable-model-delivery-profiles', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 24)?;
        transaction.commit()?;
        current = 24;
    }
    if current == 24 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_25)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (25, 'complete-nested-research-operation-lineage', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 25)?;
        transaction.commit()?;
        current = 25;
    }
    if current == 25 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(MIGRATION_26)?;
        transaction.execute(
            "INSERT INTO schema_migrations(version, name, applied_at_ms)
             VALUES (26, 'pull-based-stage-issue-ledger', ?1)",
            [migration_time_ms],
        )?;
        transaction.pragma_update(None, "user_version", 26)?;
        transaction.commit()?;
        current = 26;
    }
    if current == 26 {
        migrate_stage_issue_sources(connection, migration_time_ms)?;
        current = 27;
    }
    if current == 27 { migrate_worker_handoff(connection, migration_time_ms)?; }
    Ok(())
}

#[derive(Debug, Error)]
pub enum MemoryStoreError {
    #[error("SQLite operation failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON operation failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("filesystem operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("content-addressed source evidence failed verification: {0}")]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error("invalid path: {0}")]
    InvalidPath(PathBuf),
    #[error("database has unsafe non-owner permissions: {0}")]
    UnsafePermissions(PathBuf),
    #[error("database application ID {application_id:#x} belongs to another application")]
    WrongApplicationId { application_id: i64 },
    #[error("database schema {current} is newer than this controller")]
    NewerSchema { current: i64 },
    #[error(
        "WAL checkpoint was blocked: log frames {log_frames}, checkpointed {checkpointed_frames}"
    )]
    CheckpointBusy {
        log_frames: i64,
        checkpointed_frames: i64,
    },
    #[error("backup destination already exists: {0}")]
    BackupExists(PathBuf),
    #[error(
        "backup has wrong identity: application ID {application_id:#x}, schema {schema_version}"
    )]
    BackupIdentity {
        application_id: i64,
        schema_version: i64,
    },
    #[error("backup integrity failed: {result}; foreign-key violations {foreign_key_violations}")]
    BackupIntegrity {
        result: String,
        foreign_key_violations: usize,
    },
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    #[error(
        "compaction serialized record capacity exceeded ({actual_bytes} > {maximum_bytes} bytes)"
    )]
    CompactionRecordCapacityExceeded {
        actual_bytes: usize,
        maximum_bytes: usize,
    },
    #[error("conversation is not eligible to contribute durable memory")]
    ContributionDisabled,
    #[error("the committed prompt disposition does not authorize durable memory")]
    DispositionDoesNotAuthorizeMemory,
    #[error("suspected secret rejected from durable memory: {category}")]
    SuspectedSecret { category: &'static str },
    #[error("record version or state changed concurrently")]
    StaleRevision,
    #[error("legacy plan-node attempt budget is exhausted")]
    #[deprecated(note = "ordinary workbench failures no longer exhaust a plan-node attempt limit")]
    PlanAttemptBudgetExceeded,
    #[error("causal soft-error repair budget is exhausted")]
    RepairAttemptBudgetExceeded,
    #[error("successor plan does not contain a causally novel route")]
    CausalReplanNotNovel,
    #[error("resource-pressure policy currently blocks this dispatch lane")]
    ResourceDispatchBlocked,
    #[error("attachment bytes are metadata-only and cannot enter model context")]
    AttachmentMetadataOnly,
    #[error("source was already deleted by operation {operation_id}")]
    SourceAlreadyDeleted { operation_id: String },
    #[error("conversation was already deleted by operation {operation_id}")]
    ConversationAlreadyDeleted { operation_id: String },
    #[error("durable memory usage {usage_bytes} exceeds the {limit_bytes}-byte owner quota")]
    StorageQuotaExceeded { limit_bytes: u64, usage_bytes: u64 },
    #[error("requested quota {requested_bytes} is below current counted use {current_usage_bytes}")]
    StorageQuotaBelowUsage {
        requested_bytes: u64,
        current_usage_bytes: u64,
    },
    #[error("record was not found")]
    NotFound,
    #[error("working-context artifact is unavailable: {status:?}")]
    WorkingContextUnavailable {
        status: WorkingContextArtifactStatus,
    },
    #[error("stored record failed its integrity check")]
    IntegrityMismatch,
    #[error("invalid stored value: {0}")]
    InvalidStoredValue(&'static str),
    #[error("retrieval query has no searchable terms")]
    EmptyRetrievalQuery,
}

// Rebuild only the event table CHECK, preserving every historical event byte/id/sequence.
fn migrate_worker_handoff(connection: &mut Connection, at: i64) -> Result<(), MemoryStoreError> {
    if connection.prepare("PRAGMA foreign_key_check")?.query_map([], |_| Ok(()))?.count()!=0 {return Err(MemoryStoreError::IntegrityMismatch);}
    connection.pragma_update(None,"foreign_keys","OFF")?;
    let result=(|| -> Result<(),MemoryStoreError> {
        let tx=connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sql:String=tx.query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name='worker_lease_events'",[],|r|r.get(0))?;
        if !sql.contains("'taken_over'")||sql.contains("'handed_off'"){return Err(MemoryStoreError::IntegrityMismatch);}
        let replacement=sql.replacen("worker_lease_events","worker_lease_events_v28",1).replace("'taken_over'","'taken_over', 'handed_off'");
        tx.execute_batch(&replacement)?;
        tx.execute_batch("INSERT INTO worker_lease_events_v28 SELECT * FROM worker_lease_events; DROP TABLE worker_lease_events; ALTER TABLE worker_lease_events_v28 RENAME TO worker_lease_events; CREATE INDEX worker_lease_events_by_task ON worker_lease_events(task_id,lane,event_seq); CREATE INDEX worker_lease_events_by_lease ON worker_lease_events(lease_id,event_seq); CREATE TRIGGER worker_lease_events_no_update BEFORE UPDATE ON worker_lease_events BEGIN SELECT RAISE(ABORT,'worker lease events are append-only'); END; CREATE TRIGGER worker_lease_events_no_delete BEFORE DELETE ON worker_lease_events BEGIN SELECT RAISE(ABORT,'worker lease events are append-only'); END;")?;
        if tx.prepare("PRAGMA foreign_key_check")?.query_map([], |_| Ok(()))?.count()!=0 {return Err(MemoryStoreError::IntegrityMismatch);}
        tx.execute("INSERT INTO schema_migrations(version,name,applied_at_ms) VALUES(28,'atomic-native-worker-handoff',?1)",[at])?;
        tx.pragma_update(None,"user_version",28)?;tx.commit()?;Ok(())
    })();
    connection.pragma_update(None,"foreign_keys","ON")?;result?;
    if connection.prepare("PRAGMA foreign_key_check")?.query_map([], |_| Ok(()))?.count()!=0 {return Err(MemoryStoreError::IntegrityMismatch);}
    Ok(())
}

#[cfg(test)]
#[path = "worker_handoff_migration_tests.rs"]
mod worker_handoff_migration_tests;
