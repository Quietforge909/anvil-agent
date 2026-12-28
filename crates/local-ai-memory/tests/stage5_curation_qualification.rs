use local_ai_core::{
    BranchId, ConversationId, CurationLeaseId, DispositionId, EventId, InboxEntryId, MemoryId,
    MessageId, OwnerId, ProfileId, ProjectId, Sha256Digest,
};
use local_ai_memory::{
    ClaimApplicability, ContextScope, ConversationCreate, CurationPolicy, CurationProposal,
    CurationRelation, Disposition, DispositionKind, ExternalContextExposureCreate,
    ExternalContextKind, MemoryAdmission, MemoryAuthority, MemoryControls, MemoryControlsUpdate,
    MemoryDraft, MemoryKind, MemoryLifecycle, MemoryScope, MemoryStore, MemoryStoreError,
    MemoryTopic, MemoryTopicReview, MemoryTopicReviewDecision, MemoryVerification, MessageRecord,
    MessageRole, NewMessage, RecordSource, RetentionPolicy, SourceDeletionRequest, SourceType,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use std::sync::{Arc, Barrier};
use tempfile::TempDir;

#[path = "stage5_curation_qualification/owner_batches.rs"]
mod owner_batches;
#[path = "stage5_curation_qualification/recovery.rs"]
mod recovery;
#[path = "stage5_curation_qualification/scoped.rs"]
mod scoped;

struct Fixture {
    root: TempDir,
    path: std::path::PathBuf,
    owner: OwnerId,
    profile: ProfileId,
    project: ProjectId,
    conversation: ConversationId,
    branch: BranchId,
}

impl Fixture {
    fn new() -> Self {
        let root = TempDir::new().expect("temporary root");
        Self {
            path: root.path().join("memory.sqlite3"),
            root,
            owner: OwnerId::new(),
            profile: ProfileId::new(),
            project: ProjectId::new(),
            conversation: ConversationId::new(),
            branch: BranchId::new(),
        }
    }

    fn scope(&self) -> ContextScope {
        ContextScope {
            owner_id: self.owner,
            profile_id: Some(self.profile),
            project_id: Some(self.project),
            conversation_id: Some(self.conversation),
        }
    }

    fn create(&self, store: &mut MemoryStore, temporary: bool, contribution_enabled: bool) {
        store
            .create_conversation(&ConversationCreate {
                conversation_id: self.conversation,
                initial_branch_id: self.branch,
                scope: self.scope(),
                temporary,
                contribution_enabled,
                created_at_ms: 100,
            })
            .expect("conversation");
    }
}

fn owner_message(
    store: &mut MemoryStore,
    fixture: &Fixture,
    content: &str,
    occurred_at_ms: i64,
) -> (MessageRecord, local_ai_memory::InboxEntry) {
    let (message, inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id: fixture.conversation,
                branch_id: fixture.branch,
                role: MessageRole::Owner,
                content: content.into(),
                occurred_at_ms,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            100,
        )
        .expect("owner message");
    (message, inbox)
}

fn conversation_scope(fixture: &Fixture, conversation_id: ConversationId) -> ContextScope {
    ContextScope {
        conversation_id: Some(conversation_id),
        ..fixture.scope()
    }
}

fn create_additional_conversation(
    store: &mut MemoryStore,
    fixture: &Fixture,
    conversation_id: ConversationId,
    branch_id: BranchId,
    created_at_ms: i64,
) {
    store
        .create_conversation(&ConversationCreate {
            conversation_id,
            initial_branch_id: branch_id,
            scope: conversation_scope(fixture, conversation_id),
            temporary: false,
            contribution_enabled: true,
            created_at_ms,
        })
        .expect("additional conversation");
}

fn owner_message_in(
    store: &mut MemoryStore,
    conversation_id: ConversationId,
    branch_id: BranchId,
    content: &str,
    occurred_at_ms: i64,
) -> (MessageRecord, local_ai_memory::InboxEntry) {
    let (message, inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: content.into(),
                occurred_at_ms,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            100,
        )
        .expect("owner message in conversation");
    (message, inbox)
}

fn commit_disposition_in(
    store: &mut MemoryStore,
    fixture: &Fixture,
    conversation_id: ConversationId,
    inbox: &local_ai_memory::InboxEntry,
    kind: DispositionKind,
    occurred_at_ms: i64,
) {
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms,
                rationale: "curation test disposition".into(),
            },
            &conversation_scope(fixture, conversation_id),
        )
        .expect("owner disposition in conversation");
}

fn commit_owner_disposition(
    store: &mut MemoryStore,
    fixture: &Fixture,
    inbox: &local_ai_memory::InboxEntry,
    kind: DispositionKind,
    occurred_at_ms: i64,
) {
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms,
                rationale: "curation test disposition".into(),
            },
            &fixture.scope(),
        )
        .expect("owner disposition");
}

fn curation_proposal(
    topic_key: &str,
    relation: CurationRelation,
    content: &str,
    source_message_id: MessageId,
) -> CurationProposal {
    CurationProposal {
        topic_key: topic_key.into(),
        relation,
        scope_kind: MemoryScope::Profile,
        kind: MemoryKind::Preference,
        content: content.into(),
        source_message_ids: vec![source_message_id],
        confidence_micros: 900_000,
        importance_micros: 700_000,
        confidence_reason: "source directly supports this concise preference".into(),
    }
}

fn settle_one_explicit_topic(
    store: &mut MemoryStore,
    fixture: &Fixture,
    topic_key: &str,
) -> MemoryTopic {
    fixture.create(store, false, true);
    let (source, source_inbox) =
        owner_message(store, fixture, "Please remember the integrity canary.", 110);
    let (_, eligibility) = owner_message(store, fixture, "Continue.", 120);
    commit_owner_disposition(store, fixture, &source_inbox, DispositionKind::Control, 121);
    commit_owner_disposition(
        store,
        fixture,
        &eligibility,
        DispositionKind::AnswerOnly,
        122,
    );
    let lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("integrity claim")
        .expect("integrity lease");
    store
        .settle_curation(
            lease.lease_id,
            EventId::new(),
            &[curation_proposal(
                topic_key,
                CurationRelation::New,
                "Integrity canary is retained.",
                source.message_id,
            )],
            &ClaimApplicability::default(),
            201,
            policy(),
        )
        .expect("integrity settlement")
        .remove(0)
}

fn policy() -> CurationPolicy {
    CurationPolicy {
        minimum_owner_messages: 2,
        idle_interval_ms: 10,
        lease_duration_ms: 50,
        maximum_messages_per_batch: 4,
        candidate_ttl_ms: 1_000,
    }
}

fn external_context_exposure(
    fixture: &Fixture,
    exposure_id: EventId,
    context_kind: ExternalContextKind,
    source_id: &str,
    observed_at_ms: i64,
    recorded_at_ms: i64,
) -> ExternalContextExposureCreate {
    ExternalContextExposureCreate {
        exposure_id,
        authorizing_owner_id: fixture.owner,
        conversation_id: fixture.conversation,
        branch_id: fixture.branch,
        context_kind,
        source_id: source_id.into(),
        source_sha256: Sha256Digest::hash(source_id.as_bytes()),
        observed_at_ms,
        recorded_at_ms,
    }
}

fn remember_curation_beacon(store: &mut MemoryStore, fixture: &Fixture) -> MemoryId {
    let (source_message, source_inbox) = owner_message(
        store,
        fixture,
        "Please remember that the curation beacon is amber.",
        110,
    );
    owner_message(
        store,
        fixture,
        "This independent second message makes the conversation eligible.",
        120,
    );
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: source_inbox.inbox_entry_id,
                kind: DispositionKind::Control,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: 121,
                rationale: "explicit memory request".into(),
            },
            &fixture.scope(),
        )
        .expect("memory authorization");
    let memory_id = MemoryId::new();
    store
        .remember_owner(
            &MemoryDraft {
                memory_id,
                expected_prior: None,
                scope_kind: MemoryScope::Project,
                scope: ContextScope {
                    conversation_id: None,
                    ..fixture.scope()
                },
                applicability: ClaimApplicability::default(),
                kind: MemoryKind::Preference,
                content: "curationbeacon amber".into(),
                sources: vec![RecordSource {
                    source_type: SourceType::OwnerMessage,
                    source_id: source_message.message_id.to_string(),
                    source_sha256: source_message.integrity_sha256,
                    provenance: "exact retained owner message".into(),
                }],
                provenance: "controller-authorized explicit memory".into(),
                derivation: None,
                authority: MemoryAuthority::OwnerExplicit,
                created_at_ms: 122,
                observed_at_ms: 110,
                valid_from_ms: None,
                valid_until_ms: None,
                retention: RetentionPolicy {
                    expires_at_ms: None,
                    delete_when_all_sources_deleted: true,
                },
                supersedes: None,
                corrects: None,
            },
            EventId::new(),
        )
        .expect("owner memory");
    memory_id
}

fn set_controls(
    store: &mut MemoryStore,
    fixture: &Fixture,
    current: &MemoryControls,
    recall_enabled: bool,
    proposals_enabled: bool,
    occurred_at_ms: i64,
) -> MemoryControls {
    store
        .update_memory_controls(&MemoryControlsUpdate {
            owner_id: fixture.owner,
            profile_id: Some(fixture.profile),
            expected_version: current.version,
            expected_integrity_sha256: current.integrity_sha256,
            recall_enabled,
            proposals_enabled,
            event_id: EventId::new(),
            occurred_at_ms,
        })
        .expect("control update")
}

fn memory_is_recalled(
    store: &MemoryStore,
    fixture: &Fixture,
    memory_id: MemoryId,
    at_ms: i64,
) -> bool {
    store
        .retrieve_memory_exact(
            memory_id,
            &fixture.scope(),
            &ClaimApplicability::default(),
            at_ms,
        )
        .expect("exact recall")
        .is_some()
}

#[test]
#[allow(clippy::too_many_lines)] // Keep restart, all context kinds, and scope selection visible.
fn external_context_exposure_is_durable_scoped_idempotent_and_blocks_only_its_chat() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    owner_message(&mut store, &fixture, "first exposed-chat message", 110);
    owner_message(&mut store, &fixture, "second exposed-chat message", 120);

    let clean_conversation = ConversationId::new();
    let clean_branch = BranchId::new();
    create_additional_conversation(&mut store, &fixture, clean_conversation, clean_branch, 101);
    owner_message_in(
        &mut store,
        clean_conversation,
        clean_branch,
        "first clean-chat message",
        111,
    );
    owner_message_in(
        &mut store,
        clean_conversation,
        clean_branch,
        "second clean-chat message",
        121,
    );

    let kinds = [
        ExternalContextKind::Web,
        ExternalContextKind::Mcp,
        ExternalContextKind::Browser,
        ExternalContextKind::Attachment,
        ExternalContextKind::ImportedDocument,
    ];
    let first_id = EventId::new();
    let first_create = external_context_exposure(
        &fixture,
        first_id,
        kinds[0],
        "web-result:sha256:one",
        130,
        131,
    );
    let first = store
        .record_external_context_exposure(&first_create)
        .expect("first exposure");
    assert_eq!(first.prior_curation_event_seq, 0);
    for (ordinal, kind) in kinds.iter().copied().enumerate().skip(1) {
        let source_id = format!("external-source-{ordinal}");
        store
            .record_external_context_exposure(&external_context_exposure(
                &fixture,
                EventId::new(),
                kind,
                &source_id,
                131 + i64::try_from(ordinal).expect("ordinal"),
                132 + i64::try_from(ordinal).expect("ordinal"),
            ))
            .expect("additional exposure kind");
    }
    assert_eq!(
        store
            .record_external_context_exposure(&first_create)
            .expect("exact replay"),
        first
    );
    let mut changed_replay = first_create.clone();
    changed_replay.source_id = "web-result:sha256:changed".into();
    assert!(matches!(
        store.record_external_context_exposure(&changed_replay),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert_eq!(
        store
            .external_context_exposures(fixture.owner, fixture.conversation)
            .expect("exposure list")
            .iter()
            .map(|exposure| exposure.context_kind)
            .collect::<Vec<_>>(),
        kinds
    );
    assert!(
        store
            .external_context_exposures(fixture.owner, clean_conversation)
            .expect("clean exposure list")
            .is_empty()
    );

    drop(store);
    let mut reopened = MemoryStore::open(&fixture.path, 2).expect("reopen");
    assert_eq!(
        reopened
            .external_context_exposures(fixture.owner, fixture.conversation)
            .expect("restarted exposure list")
            .len(),
        kinds.len()
    );
    let clean_lease = reopened
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("claim clean chat")
        .expect("clean chat remains eligible");
    assert_eq!(clean_lease.conversation_id, clean_conversation);
    assert!(
        reopened
            .claim_curation(CurationLeaseId::new(), EventId::new(), 201, policy())
            .expect("no exposed fallback")
            .is_none()
    );
    reopened
        .release_curation(clean_lease.lease_id, EventId::new(), 202)
        .expect("release clean lease");
}

#[test]
fn external_context_exposure_atomically_cancels_an_active_lease() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence =
        EvidenceStore::open(fixture.root.path().join("exposure-evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    owner_message(&mut store, &fixture, "first leased message", 110);
    owner_message(&mut store, &fixture, "second leased message", 120);
    let lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("claim")
        .expect("active lease");
    let create = external_context_exposure(
        &fixture,
        EventId::new(),
        ExternalContextKind::Mcp,
        "mcp:tool-result:sha256:one",
        201,
        202,
    );
    let exposure = store
        .record_external_context_exposure(&create)
        .expect("exposure cancels lease");
    assert_eq!(exposure.prior_curation_event_seq, 1);
    assert!(matches!(
        store.settle_curation(
            lease.lease_id,
            EventId::new(),
            &[],
            &ClaimApplicability::default(),
            203,
            policy(),
        ),
        Err(MemoryStoreError::StaleRevision)
    ));
    let raw = Connection::open(&fixture.path).expect("inspect cancellation");
    let active_lease: Option<String> = raw
        .query_row(
            "SELECT lease_id FROM curation_states WHERE conversation_id = ?1",
            [fixture.conversation.to_string()],
            |row| row.get(0),
        )
        .expect("lease projection");
    assert!(active_lease.is_none());
    let kinds = raw
        .prepare(
            "SELECT event_kind FROM curation_events
             WHERE conversation_id = ?1 ORDER BY event_seq",
        )
        .expect("event query")
        .query_map([fixture.conversation.to_string()], |row| {
            row.get::<_, String>(0)
        })
        .expect("events")
        .collect::<Result<Vec<_>, _>>()
        .expect("event kinds");
    assert_eq!(kinds, ["claimed", "released"]);
    drop(raw);
    assert_eq!(
        store
            .record_external_context_exposure(&create)
            .expect("exact exposure replay"),
        exposure
    );
    let report = store
        .logical_integrity_report(&evidence)
        .expect("exposure logical audit");
    assert_eq!(report.external_context_exposures, 1);
    assert_eq!(report.curation_events, 2);
}

#[test]
fn concurrent_claim_and_external_exposure_serialize_to_a_safe_state() {
    let fixture = Fixture::new();
    let mut setup = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut setup, false, true);
    owner_message(&mut setup, &fixture, "first race message", 110);
    owner_message(&mut setup, &fixture, "second race message", 120);
    drop(setup);

    let exposure_create = external_context_exposure(
        &fixture,
        EventId::new(),
        ExternalContextKind::Attachment,
        "attachment:sha256:race",
        199,
        201,
    );
    let barrier = Arc::new(Barrier::new(2));
    let exposure_path = fixture.path.clone();
    let exposure_barrier = Arc::clone(&barrier);
    let exposure_thread = std::thread::spawn(move || {
        let mut store = MemoryStore::open(&exposure_path, 2).expect("exposure connection");
        exposure_barrier.wait();
        store.record_external_context_exposure(&exposure_create)
    });
    let claim_path = fixture.path.clone();
    let claim_thread = std::thread::spawn(move || {
        let mut store = MemoryStore::open(&claim_path, 3).expect("claim connection");
        barrier.wait();
        store.claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
    });
    let exposure = exposure_thread
        .join()
        .expect("exposure thread")
        .expect("exposure result");
    let claimed = claim_thread
        .join()
        .expect("claim thread")
        .expect("claim result");

    let evidence =
        EvidenceStore::open(fixture.root.path().join("race-evidence")).expect("evidence");
    let mut reopened = MemoryStore::open(&fixture.path, 4).expect("reopen");
    match claimed {
        Some(lease) => {
            assert_eq!(exposure.prior_curation_event_seq, 1);
            assert!(matches!(
                reopened.settle_curation(
                    lease.lease_id,
                    EventId::new(),
                    &[],
                    &ClaimApplicability::default(),
                    202,
                    policy(),
                ),
                Err(MemoryStoreError::StaleRevision)
            ));
        }
        None => assert_eq!(exposure.prior_curation_event_seq, 0),
    }
    assert!(
        reopened
            .claim_curation(CurationLeaseId::new(), EventId::new(), 202, policy())
            .expect("post-race claim")
            .is_none()
    );
    let report = reopened
        .logical_integrity_report(&evidence)
        .expect("race logical audit");
    assert_eq!(report.external_context_exposures, 1);
}

#[test]
fn expired_lease_is_terminalized_as_expired_when_external_context_arrives() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    owner_message(&mut store, &fixture, "first expiry message", 110);
    owner_message(&mut store, &fixture, "second expiry message", 120);
    let lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("claim")
        .expect("active lease");
    assert_eq!(lease.expires_at_ms, 250);
    store
        .record_external_context_exposure(&external_context_exposure(
            &fixture,
            EventId::new(),
            ExternalContextKind::Browser,
            "browser-session:sha256:one",
            251,
            260,
        ))
        .expect("expired exposure cancellation");
    let expired_count: i64 = Connection::open(&fixture.path)
        .expect("inspect expiry")
        .query_row(
            "SELECT COUNT(*) FROM curation_events
             WHERE lease_id = ?1 AND event_kind = 'expired'",
            [lease.lease_id.to_string()],
            |row| row.get(0),
        )
        .expect("expired event");
    assert_eq!(expired_count, 1);
}

#[test]
fn external_context_exposure_rejects_scope_time_secret_and_owner_violations() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let other_conversation = ConversationId::new();
    let other_branch = BranchId::new();
    create_additional_conversation(&mut store, &fixture, other_conversation, other_branch, 101);

    let mut wrong_owner = external_context_exposure(
        &fixture,
        EventId::new(),
        ExternalContextKind::Web,
        "web-source",
        110,
        111,
    );
    wrong_owner.authorizing_owner_id = OwnerId::new();
    assert!(matches!(
        store.record_external_context_exposure(&wrong_owner),
        Err(MemoryStoreError::NotFound)
    ));

    let mut wrong_branch = external_context_exposure(
        &fixture,
        EventId::new(),
        ExternalContextKind::Attachment,
        "attachment-source",
        110,
        111,
    );
    wrong_branch.branch_id = other_branch;
    assert!(matches!(
        store.record_external_context_exposure(&wrong_branch),
        Err(MemoryStoreError::InvalidInput(
            "external context exposure scope"
        ))
    ));

    let before_branch = external_context_exposure(
        &fixture,
        EventId::new(),
        ExternalContextKind::ImportedDocument,
        "document-source",
        99,
        100,
    );
    assert!(matches!(
        store.record_external_context_exposure(&before_branch),
        Err(MemoryStoreError::InvalidInput(
            "external context exposure scope"
        ))
    ));

    let secret = external_context_exposure(
        &fixture,
        EventId::new(),
        ExternalContextKind::Mcp,
        "api_key = 'abcdefghijklmno'",
        110,
        111,
    );
    assert!(matches!(
        store.record_external_context_exposure(&secret),
        Err(MemoryStoreError::SuspectedSecret { .. })
    ));
    assert!(matches!(
        store.external_context_exposures(OwnerId::new(), fixture.conversation),
        Err(MemoryStoreError::NotFound)
    ));
    let exposure_count: i64 = Connection::open(&fixture.path)
        .expect("inspect rejected exposures")
        .query_row(
            "SELECT COUNT(*) FROM external_context_exposures",
            [],
            |row| row.get(0),
        )
        .expect("exposure count");
    assert_eq!(exposure_count, 0);
}

#[test]
fn external_context_exposure_is_append_only_and_corruption_fails_closed() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence =
        EvidenceStore::open(fixture.root.path().join("tamper-evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let exposure = store
        .record_external_context_exposure(&external_context_exposure(
            &fixture,
            EventId::new(),
            ExternalContextKind::Web,
            "web-result:sha256:tamper",
            110,
            111,
        ))
        .expect("exposure");
    assert_eq!(
        store
            .logical_integrity_report(&evidence)
            .expect("clean audit")
            .external_context_exposures,
        1
    );
    drop(store);

    let raw = Connection::open(&fixture.path).expect("raw tamper connection");
    assert!(
        raw.execute(
            "UPDATE external_context_exposures SET prior_curation_event_seq = 1
             WHERE exposure_id = ?1",
            [exposure.exposure_id.to_string()],
        )
        .is_err()
    );
    assert!(
        raw.execute(
            "DELETE FROM external_context_exposures WHERE exposure_id = ?1",
            [exposure.exposure_id.to_string()],
        )
        .is_err()
    );
    raw.execute_batch("DROP TRIGGER external_context_exposures_no_update")
        .expect("simulate trigger loss");
    raw.execute(
        "UPDATE external_context_exposures SET prior_curation_event_seq = 1
         WHERE exposure_id = ?1",
        [exposure.exposure_id.to_string()],
    )
    .expect("simulate projection corruption");
    drop(raw);

    let reopened = MemoryStore::open(&fixture.path, 2).expect("reopen corrupt store");
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn recall_and_proposal_controls_are_independent_and_cas_bound() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let memory_id = remember_curation_beacon(&mut store, &fixture);

    let initial = store
        .memory_controls(fixture.owner, Some(fixture.profile))
        .expect("initial controls");
    assert!(initial.recall_enabled && initial.proposals_enabled);
    assert!(memory_is_recalled(&store, &fixture, memory_id, 200));

    let recall_off = set_controls(&mut store, &fixture, &initial, false, true, 130);
    assert!(!memory_is_recalled(&store, &fixture, memory_id, 200));
    let lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("claim while proposals enabled")
        .expect("eligible lease");
    store
        .release_curation(lease.lease_id, EventId::new(), 201)
        .expect("release");

    let recall_on_proposals_off = set_controls(&mut store, &fixture, &recall_off, true, false, 202);
    assert!(memory_is_recalled(&store, &fixture, memory_id, 210));
    assert!(
        store
            .claim_curation(CurationLeaseId::new(), EventId::new(), 220, policy())
            .expect("proposal-off claim")
            .is_none()
    );
    assert!(matches!(
        store.update_memory_controls(&MemoryControlsUpdate {
            owner_id: fixture.owner,
            profile_id: Some(fixture.profile),
            expected_version: recall_off.version,
            expected_integrity_sha256: recall_off.integrity_sha256,
            recall_enabled: true,
            proposals_enabled: true,
            event_id: EventId::new(),
            occurred_at_ms: 230,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert!(!recall_on_proposals_off.proposals_enabled);
    assert!(fixture.root.path().exists());
}

#[test]
fn leases_are_bounded_idempotent_expirable_and_do_not_store_message_text_in_events() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    owner_message(&mut store, &fixture, "first private curation sentence", 110);
    owner_message(
        &mut store,
        &fixture,
        "second private curation sentence",
        120,
    );
    owner_message(&mut store, &fixture, "third private curation sentence", 130);

    let lease_id = CurationLeaseId::new();
    let claim_event = EventId::new();
    let lease = store
        .claim_curation(lease_id, claim_event, 200, policy())
        .expect("claim")
        .expect("lease");
    assert_eq!(lease.messages.len(), 3);
    assert_eq!(lease.after_seq, 0);
    assert_eq!(lease.through_seq, lease.messages[2].seq);
    assert_eq!(
        store
            .claim_curation(lease_id, claim_event, 201, policy())
            .expect("idempotent retry"),
        Some(lease.clone())
    );
    assert!(matches!(
        store.claim_curation(lease_id, EventId::new(), 202, policy()),
        Err(MemoryStoreError::StaleRevision)
    ));

    owner_message(
        &mut store,
        &fixture,
        "a message arriving during the lease remains beyond its batch",
        203,
    );
    let event_payload: String = Connection::open(&fixture.path)
        .expect("inspect events")
        .query_row(
            "SELECT payload_json FROM curation_events WHERE event_id = ?1",
            [claim_event.to_string()],
            |row| row.get(0),
        )
        .expect("claim event");
    assert!(!event_payload.contains("private curation sentence"));
    assert!(!event_payload.contains("arriving during the lease"));

    let replacement_id = CurationLeaseId::new();
    let replacement = store
        .claim_curation(replacement_id, EventId::new(), 250, policy())
        .expect("expired lease reconciliation")
        .expect("replacement lease");
    assert_ne!(replacement.lease_id, lease_id);
    assert_eq!(replacement.after_seq, 0);
    assert_eq!(replacement.messages.len(), 4);
    let expired_count: i64 = Connection::open(&fixture.path)
        .expect("inspect expiry")
        .query_row(
            "SELECT COUNT(*) FROM curation_events
             WHERE lease_id = ?1 AND event_kind = 'expired'",
            [lease_id.to_string()],
            |row| row.get(0),
        )
        .expect("expired event");
    assert_eq!(expired_count, 1);
    assert!(matches!(
        store.claim_curation(lease_id, claim_event, 251, policy()),
        Err(MemoryStoreError::StaleRevision)
    ));
}

#[test]
fn temporary_contribution_disabled_and_invalid_policy_never_claim() {
    for (temporary, contribution_enabled) in [(true, true), (false, false)] {
        let fixture = Fixture::new();
        let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
        fixture.create(&mut store, temporary, contribution_enabled);
        owner_message(&mut store, &fixture, "first owner message", 110);
        owner_message(&mut store, &fixture, "second owner message", 120);
        assert!(
            store
                .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
                .expect("ineligible claim")
                .is_none()
        );
    }

    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let invalid = CurationPolicy {
        minimum_owner_messages: 2,
        maximum_messages_per_batch: 1,
        ..policy()
    };
    assert!(matches!(
        store.claim_curation(CurationLeaseId::new(), EventId::new(), 200, invalid),
        Err(MemoryStoreError::InvalidInput("curation policy"))
    ));
    assert_eq!(Sha256Digest::hash(b"fixture").as_bytes().len(), 32);
}

#[test]
fn logical_integrity_covers_control_events_and_curation_projections() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    owner_message(&mut store, &fixture, "first audit message", 110);
    owner_message(&mut store, &fixture, "second audit message", 120);
    store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("claim")
        .expect("active lease");
    let report = store
        .logical_integrity_report(&evidence)
        .expect("complete logical audit");
    assert_eq!(report.memory_controls, 2);
    assert_eq!(report.memory_control_events, 2);
    assert_eq!(report.curation_states, 1);
    assert_eq!(report.curation_events, 1);
    drop(store);

    let raw = Connection::open(&fixture.path).expect("raw projection corruption");
    raw.execute(
        "UPDATE curation_states SET last_activity_at_ms = 121
         WHERE conversation_id = ?1",
        [fixture.conversation.to_string()],
    )
    .expect("corrupt last activity projection");
    drop(raw);
    let reopened = MemoryStore::open(&fixture.path, 2).expect("reopen");
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));

    let second = Fixture::new();
    let mut second_store = MemoryStore::open(&second.path, 1).expect("second store");
    let second_evidence =
        EvidenceStore::open(second.root.path().join("evidence")).expect("second evidence");
    second.create(&mut second_store, false, true);
    drop(second_store);
    let raw = Connection::open(&second.path).expect("raw control corruption");
    raw.execute(
        "UPDATE memory_controls SET recall_enabled = 0 WHERE profile_id = ?1",
        [second.profile.to_string()],
    )
    .expect("corrupt control projection");
    drop(raw);
    let reopened = MemoryStore::open(&second.path, 2).expect("reopen second");
    assert!(matches!(
        reopened.logical_integrity_report(&second_evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn explicit_curation_is_owner_approved_and_exact_settlement_retry_is_idempotent() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let (source, source_inbox) = owner_message(
        &mut store,
        &fixture,
        "Please remember my editor theme preference from this message.",
        110,
    );
    let (_, eligibility_inbox) = owner_message(
        &mut store,
        &fixture,
        "A second message makes this batch eligible.",
        120,
    );
    commit_owner_disposition(
        &mut store,
        &fixture,
        &source_inbox,
        DispositionKind::Control,
        121,
    );
    commit_owner_disposition(
        &mut store,
        &fixture,
        &eligibility_inbox,
        DispositionKind::AnswerOnly,
        122,
    );
    let lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("claim")
        .expect("lease");
    let event_id = EventId::new();
    let proposals = vec![curation_proposal(
        "preference.editor_theme",
        CurationRelation::New,
        "Editor theme is solarized dark.",
        source.message_id,
    )];
    let topics = store
        .settle_curation(
            lease.lease_id,
            event_id,
            &proposals,
            &ClaimApplicability::default(),
            201,
            policy(),
        )
        .expect("settlement");
    assert_eq!(topics.len(), 1);
    assert!(topics[0].explicit_owner);
    let memory = store
        .current_memory(topics[0].current_memory.memory_id)
        .expect("current memory");
    assert_eq!(memory.authority, MemoryAuthority::OwnerExplicit);
    assert_eq!(memory.state.admission, MemoryAdmission::Recallable);
    assert_eq!(memory.state.verification, MemoryVerification::OwnerApproved);
    assert_eq!(memory.state.lifecycle, MemoryLifecycle::Current);
    let evidence = EvidenceStore::open(fixture.root.path().join("settlement-evidence"))
        .expect("settlement evidence");
    let report = store
        .logical_integrity_report(&evidence)
        .expect("settlement logical integrity");
    assert_eq!(report.memory_topics, 1);
    assert_eq!(report.topic_observations, 1);

    let retry = store
        .settle_curation(
            lease.lease_id,
            event_id,
            &proposals,
            &ClaimApplicability::default(),
            202,
            policy(),
        )
        .expect("exact committed retry");
    assert_eq!(retry, topics);
    let mut changed = proposals.clone();
    changed[0].content = "Editor theme is light.".into();
    assert!(matches!(
        store.settle_curation(
            lease.lease_id,
            event_id,
            &changed,
            &ClaimApplicability::default(),
            203,
            policy(),
        ),
        Err(MemoryStoreError::StaleRevision)
    ));
    let settlement_count: i64 = Connection::open(&fixture.path)
        .expect("inspect settlement")
        .query_row(
            "SELECT COUNT(*) FROM curation_events
             WHERE lease_id = ?1 AND event_kind = 'settled'",
            [lease.lease_id.to_string()],
            |row| row.get(0),
        )
        .expect("settlement count");
    assert_eq!(settlement_count, 1);
}

#[test]
#[allow(clippy::too_many_lines)] // Keep both independent-chat settlements visible in one test.
fn independent_chat_reinforcement_promotes_one_stable_inferred_topic() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let (first_source, first_inbox) =
        owner_message(&mut store, &fixture, "I usually prefer compact logs.", 110);
    let (_, first_eligibility) = owner_message(&mut store, &fixture, "Continue.", 120);
    for inbox in [&first_inbox, &first_eligibility] {
        commit_owner_disposition(
            &mut store,
            &fixture,
            inbox,
            DispositionKind::AnswerOnly,
            121,
        );
    }
    let first_lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("first claim")
        .expect("first lease");
    let first = store
        .settle_curation(
            first_lease.lease_id,
            EventId::new(),
            &[curation_proposal(
                "preference.log_density",
                CurationRelation::New,
                "Prefer compact logs.",
                first_source.message_id,
            )],
            &ClaimApplicability::default(),
            201,
            policy(),
        )
        .expect("first settlement");
    let candidate = store
        .current_memory(first[0].current_memory.memory_id)
        .expect("candidate");
    assert_eq!(
        candidate.state,
        local_ai_memory::MemoryState::MODEL_CANDIDATE
    );

    let second_conversation = ConversationId::new();
    let second_branch = BranchId::new();
    create_additional_conversation(
        &mut store,
        &fixture,
        second_conversation,
        second_branch,
        300,
    );
    let (second_source, second_inbox) = owner_message_in(
        &mut store,
        second_conversation,
        second_branch,
        "Compact logs are still my preference.",
        310,
    );
    let (_, second_eligibility) = owner_message_in(
        &mut store,
        second_conversation,
        second_branch,
        "Proceed with the task.",
        320,
    );
    for inbox in [&second_inbox, &second_eligibility] {
        commit_disposition_in(
            &mut store,
            &fixture,
            second_conversation,
            inbox,
            DispositionKind::AnswerOnly,
            321,
        );
    }
    let second_lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 400, policy())
        .expect("second claim")
        .expect("second lease");
    let reinforced = store
        .settle_curation(
            second_lease.lease_id,
            EventId::new(),
            &[curation_proposal(
                "preference.log_density",
                CurationRelation::Reinforce,
                "Prefer compact logs.",
                second_source.message_id,
            )],
            &ClaimApplicability::default(),
            401,
            policy(),
        )
        .expect("reinforcement");
    assert_eq!(reinforced[0].topic_id, first[0].topic_id);
    assert_eq!(reinforced[0].recurrence_count, 2);
    assert_eq!(reinforced[0].independent_conversation_count, 2);
    let promoted = store
        .current_memory(reinforced[0].current_memory.memory_id)
        .expect("promoted memory");
    assert_eq!(promoted.state.admission, MemoryAdmission::Recallable);
    assert_eq!(promoted.state.verification, MemoryVerification::Unverified);
    assert!(
        store
            .retrieve_memory_exact(
                promoted.memory_id,
                &conversation_scope(&fixture, second_conversation),
                &ClaimApplicability::default(),
                402,
            )
            .expect("cross-chat recall")
            .is_some()
    );
    let deletion_request = SourceDeletionRequest {
        operation_id: EventId::new(),
        authorizing_owner_id: fixture.owner,
        source_type: SourceType::OwnerMessage,
        source_id: first_source.message_id.to_string(),
        source_sha256: first_source.integrity_sha256,
        occurred_at_ms: 410,
    };
    let deletion = store
        .invalidate_source(&deletion_request)
        .expect("first independent source deletion");
    assert_eq!((deletion.memory_rewritten, deletion.memory_deleted), (1, 0));
    assert_eq!(
        store
            .invalidate_source(&deletion_request)
            .expect("idempotent deletion replay"),
        deletion
    );
    let rebound_topic = store
        .current_topic(reinforced[0].topic_id)
        .expect("rebound topic");
    assert_eq!(rebound_topic.current_memory.memory_id, promoted.memory_id);
    assert_eq!(rebound_topic.current_memory.version, promoted.version + 1);
    let surviving = store
        .current_memory(promoted.memory_id)
        .expect("independently supported memory");
    assert_eq!(surviving.sources.len(), 1);
    assert_eq!(
        surviving.sources[0].source_id,
        second_source.message_id.to_string()
    );
    assert_eq!(surviving.state.admission, MemoryAdmission::Recallable);
    assert!(
        store
            .retrieve_memory_exact(
                surviving.memory_id,
                &conversation_scope(&fixture, second_conversation),
                &ClaimApplicability::default(),
                411,
            )
            .expect("surviving recall")
            .is_some()
    );
    let evidence =
        EvidenceStore::open(fixture.root.path().join("reinforcement-evidence")).expect("evidence");
    let report = store
        .logical_integrity_report(&evidence)
        .expect("source-rebound integrity");
    assert_eq!(report.source_deletion_tombstones, 1);
}

#[test]
#[allow(clippy::too_many_lines)] // Keep current, pending, and disputed assertions together.
fn inferred_update_stays_pending_and_dispute_removes_both_values_from_recall() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let (explicit_source, explicit_inbox) = owner_message(
        &mut store,
        &fixture,
        "Remember the update value and the disputed value.",
        110,
    );
    let (_, eligibility) = owner_message(&mut store, &fixture, "Continue.", 120);
    commit_owner_disposition(
        &mut store,
        &fixture,
        &explicit_inbox,
        DispositionKind::Control,
        121,
    );
    commit_owner_disposition(
        &mut store,
        &fixture,
        &eligibility,
        DispositionKind::AnswerOnly,
        122,
    );
    let first_lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("first claim")
        .expect("first lease");
    let initial = store
        .settle_curation(
            first_lease.lease_id,
            EventId::new(),
            &[
                curation_proposal(
                    "preference.pending_update",
                    CurationRelation::New,
                    "Use the original update value.",
                    explicit_source.message_id,
                ),
                curation_proposal(
                    "preference.disputed_value",
                    CurationRelation::New,
                    "Use the original disputed value.",
                    explicit_source.message_id,
                ),
            ],
            &ClaimApplicability::default(),
            201,
            policy(),
        )
        .expect("initial topics");

    let second_conversation = ConversationId::new();
    let second_branch = BranchId::new();
    create_additional_conversation(
        &mut store,
        &fixture,
        second_conversation,
        second_branch,
        300,
    );
    let (inferred_source, inferred_inbox) = owner_message_in(
        &mut store,
        second_conversation,
        second_branch,
        "The values may now be different.",
        310,
    );
    let (_, inferred_eligibility) = owner_message_in(
        &mut store,
        second_conversation,
        second_branch,
        "Continue.",
        320,
    );
    for inbox in [&inferred_inbox, &inferred_eligibility] {
        commit_disposition_in(
            &mut store,
            &fixture,
            second_conversation,
            inbox,
            DispositionKind::AnswerOnly,
            321,
        );
    }
    let second_lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 400, policy())
        .expect("second claim")
        .expect("second lease");
    let changed = store
        .settle_curation(
            second_lease.lease_id,
            EventId::new(),
            &[
                curation_proposal(
                    "preference.pending_update",
                    CurationRelation::Update,
                    "Use the proposed replacement value.",
                    inferred_source.message_id,
                ),
                curation_proposal(
                    "preference.disputed_value",
                    CurationRelation::Dispute,
                    "Use the contradictory disputed value.",
                    inferred_source.message_id,
                ),
            ],
            &ClaimApplicability::default(),
            401,
            policy(),
        )
        .expect("changed topics");

    let updated = changed
        .iter()
        .find(|topic| topic.topic_key == "preference.pending_update")
        .expect("updated topic");
    assert_eq!(updated.current_memory, initial[0].current_memory);
    let pending_update = updated.pending_memory.expect("pending update");
    assert!(
        store
            .retrieve_memory_exact(
                updated.current_memory.memory_id,
                &fixture.scope(),
                &ClaimApplicability::default(),
                402,
            )
            .expect("current update recall")
            .is_some()
    );
    assert!(
        store
            .retrieve_memory_exact(
                pending_update.memory_id,
                &fixture.scope(),
                &ClaimApplicability::default(),
                402,
            )
            .expect("pending update exclusion")
            .is_none()
    );

    let disputed = changed
        .iter()
        .find(|topic| topic.topic_key == "preference.disputed_value")
        .expect("disputed topic");
    let pending_dispute = disputed.pending_memory.expect("pending dispute");
    for memory_id in [disputed.current_memory.memory_id, pending_dispute.memory_id] {
        let record = store.current_memory(memory_id).expect("disputed memory");
        assert_eq!(record.state.verification, MemoryVerification::Disputed);
        assert!(
            store
                .retrieve_memory_exact(
                    memory_id,
                    &fixture.scope(),
                    &ClaimApplicability::default(),
                    402,
                )
                .expect("disputed exclusion")
                .is_none()
        );
    }

    let accept_update = MemoryTopicReview {
        topic_id: updated.topic_id,
        expected_topic_integrity_sha256: updated.integrity_sha256,
        expected_current: updated.current_memory,
        expected_pending: pending_update,
        decision: MemoryTopicReviewDecision::AcceptPending,
        authorizing_owner_id: fixture.owner,
        event_id: EventId::new(),
        occurred_at_ms: 410,
    };
    let stale_competing_review = MemoryTopicReview {
        decision: MemoryTopicReviewDecision::RetainCurrent,
        event_id: EventId::new(),
        ..accept_update.clone()
    };
    let accepted = store
        .review_memory_topic(&accept_update)
        .expect("accept pending update");
    assert_eq!(accepted.current_memory, pending_update);
    assert!(accepted.pending_memory.is_none());
    assert!(matches!(
        store.review_memory_topic(&stale_competing_review),
        Err(MemoryStoreError::StaleRevision)
    ));
    let accepted_memory = store
        .current_memory(pending_update.memory_id)
        .expect("accepted pending memory");
    assert_eq!(
        accepted_memory.state,
        local_ai_memory::MemoryState::OWNER_APPROVED
    );
    let superseded_memory = store
        .current_memory(updated.current_memory.memory_id)
        .expect("superseded former current");
    assert_eq!(
        superseded_memory.state.lifecycle,
        MemoryLifecycle::Superseded
    );

    let retained = store
        .review_memory_topic(&MemoryTopicReview {
            topic_id: disputed.topic_id,
            expected_topic_integrity_sha256: disputed.integrity_sha256,
            expected_current: disputed.current_memory,
            expected_pending: pending_dispute,
            decision: MemoryTopicReviewDecision::RetainCurrent,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 411,
        })
        .expect("retain disputed current");
    assert_eq!(retained.current_memory, disputed.current_memory);
    assert!(retained.pending_memory.is_none());
    let retained_memory = store
        .current_memory(retained.current_memory.memory_id)
        .expect("retained current memory");
    assert_eq!(
        retained_memory.state,
        local_ai_memory::MemoryState::OWNER_APPROVED
    );
    let rejected_pending = store
        .current_memory(pending_dispute.memory_id)
        .expect("rejected pending dispute");
    assert_eq!(rejected_pending.state.lifecycle, MemoryLifecycle::Rejected);
    let evidence = EvidenceStore::open(fixture.root.path().join("changed-topic-evidence"))
        .expect("changed topic evidence");
    let report = store
        .logical_integrity_report(&evidence)
        .expect("changed topic logical integrity");
    assert_eq!(report.memory_topics, 2);
    assert_eq!(report.topic_observations, 4);
    assert_eq!(report.topic_review_events, 2);
}

#[test]
fn rejected_settlements_are_atomic_and_messages_arriving_during_a_lease_remain_pending() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let (source, source_inbox) = owner_message(&mut store, &fixture, "An ordinary source.", 110);
    let (_, eligibility) = owner_message(&mut store, &fixture, "Continue.", 120);
    for inbox in [&source_inbox, &eligibility] {
        commit_owner_disposition(
            &mut store,
            &fixture,
            inbox,
            DispositionKind::AnswerOnly,
            121,
        );
    }
    let lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("claim")
        .expect("lease");
    let mut outside_source = curation_proposal(
        "preference.atomic_rejection",
        CurationRelation::New,
        "A safe candidate.",
        MessageId::new(),
    );
    assert!(matches!(
        store.settle_curation(
            lease.lease_id,
            EventId::new(),
            &[outside_source.clone()],
            &ClaimApplicability::default(),
            201,
            policy(),
        ),
        Err(MemoryStoreError::InvalidInput(
            "curation source outside lease"
        ))
    ));
    outside_source.source_message_ids = vec![source.message_id];
    outside_source.content = "api_key = 'abcdefghijklmno'".into();
    assert!(matches!(
        store.settle_curation(
            lease.lease_id,
            EventId::new(),
            &[outside_source],
            &ClaimApplicability::default(),
            202,
            policy(),
        ),
        Err(MemoryStoreError::SuspectedSecret { .. })
    ));
    let raw = Connection::open(&fixture.path).expect("inspect rollback");
    let (topics, observations, settled): (i64, i64, i64) = raw
        .query_row(
            "SELECT
                (SELECT COUNT(*) FROM memory_topics),
                (SELECT COUNT(*) FROM topic_observations),
                (SELECT COUNT(*) FROM curation_events WHERE event_kind = 'settled')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("rolled back state");
    assert_eq!((topics, observations, settled), (0, 0, 0));
    drop(raw);

    owner_message(
        &mut store,
        &fixture,
        "First message arriving after the lease snapshot.",
        203,
    );
    owner_message(
        &mut store,
        &fixture,
        "Second message arriving after the lease snapshot.",
        204,
    );
    store
        .settle_curation(
            lease.lease_id,
            EventId::new(),
            &[],
            &ClaimApplicability::default(),
            205,
            policy(),
        )
        .expect("empty abstention settlement");
    let next = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 300, policy())
        .expect("next claim")
        .expect("pending post-lease batch");
    assert_eq!(next.after_seq, lease.through_seq);
    assert_eq!(next.messages.len(), 2);
}

#[test]
fn one_hundred_equivalent_observations_remain_one_bounded_topic() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let mut expected_topic_id = None;
    for index in 0_i64..100 {
        let (conversation_id, branch_id) = if index == 0 {
            fixture.create(&mut store, false, true);
            (fixture.conversation, fixture.branch)
        } else {
            let conversation_id = ConversationId::new();
            let branch_id = BranchId::new();
            create_additional_conversation(
                &mut store,
                &fixture,
                conversation_id,
                branch_id,
                1_000 + index * 100,
            );
            (conversation_id, branch_id)
        };
        let start = 1_010 + index * 100;
        let (source, source_inbox) = owner_message_in(
            &mut store,
            conversation_id,
            branch_id,
            "I prefer bounded controller logs.",
            start,
        );
        let (_, eligibility) = owner_message_in(
            &mut store,
            conversation_id,
            branch_id,
            "Continue.",
            start + 1,
        );
        for inbox in [&source_inbox, &eligibility] {
            commit_disposition_in(
                &mut store,
                &fixture,
                conversation_id,
                inbox,
                DispositionKind::AnswerOnly,
                start + 2,
            );
        }
        let lease = store
            .claim_curation(CurationLeaseId::new(), EventId::new(), start + 20, policy())
            .expect("duplicate claim")
            .expect("duplicate lease");
        assert_eq!(lease.conversation_id, conversation_id);
        let relation = if index == 0 {
            CurationRelation::New
        } else {
            CurationRelation::Reinforce
        };
        let topics = store
            .settle_curation(
                lease.lease_id,
                EventId::new(),
                &[curation_proposal(
                    "preference.bounded_logs",
                    relation,
                    "Prefer bounded controller logs.",
                    source.message_id,
                )],
                &ClaimApplicability::default(),
                start + 21,
                policy(),
            )
            .expect("duplicate settlement");
        expected_topic_id.get_or_insert(topics[0].topic_id);
        assert_eq!(Some(topics[0].topic_id), expected_topic_id);
    }
    let raw = Connection::open(&fixture.path).expect("inspect bounded topics");
    let (topics, memory_versions, observations): (i64, i64, i64) = raw
        .query_row(
            "SELECT
                (SELECT COUNT(*) FROM memory_topics),
                (SELECT COUNT(*) FROM memory_versions),
                (SELECT COUNT(*) FROM topic_observations)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("bounded counts");
    assert_eq!((topics, memory_versions, observations), (1, 1, 100));
    let topic = store
        .current_topic(expected_topic_id.expect("stable topic ID"))
        .expect("stable topic");
    assert_eq!(topic.recurrence_count, 100);
    assert_eq!(topic.independent_conversation_count, 100);
}

#[test]
fn logical_integrity_fails_closed_for_topic_and_observation_corruption() {
    let topic_fixture = Fixture::new();
    let mut topic_store = MemoryStore::open(&topic_fixture.path, 1).expect("topic store");
    settle_one_explicit_topic(
        &mut topic_store,
        &topic_fixture,
        "preference.topic_integrity",
    );
    let topic_evidence =
        EvidenceStore::open(topic_fixture.root.path().join("evidence")).expect("topic evidence");
    topic_store
        .logical_integrity_report(&topic_evidence)
        .expect("clean topic integrity");
    drop(topic_store);
    let raw = Connection::open(&topic_fixture.path).expect("topic corruption connection");
    raw.execute("UPDATE memory_topics SET recurrence_count = 9", [])
        .expect("corrupt topic projection");
    drop(raw);
    let reopened = MemoryStore::open(&topic_fixture.path, 2).expect("reopen topic store");
    assert!(matches!(
        reopened.logical_integrity_report(&topic_evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));

    let observation_fixture = Fixture::new();
    let mut observation_store =
        MemoryStore::open(&observation_fixture.path, 1).expect("observation store");
    settle_one_explicit_topic(
        &mut observation_store,
        &observation_fixture,
        "preference.observation_integrity",
    );
    let observation_evidence =
        EvidenceStore::open(observation_fixture.root.path().join("evidence"))
            .expect("observation evidence");
    observation_store
        .logical_integrity_report(&observation_evidence)
        .expect("clean observation integrity");
    drop(observation_store);
    let raw =
        Connection::open(&observation_fixture.path).expect("observation corruption connection");
    raw.execute_batch(
        "DROP TRIGGER topic_observations_no_update;
         UPDATE topic_observations SET observed_at_ms = observed_at_ms + 1;",
    )
    .expect("corrupt append-only observation");
    drop(raw);
    let reopened =
        MemoryStore::open(&observation_fixture.path, 2).expect("reopen observation store");
    assert!(matches!(
        reopened.logical_integrity_report(&observation_evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn source_deletion_tombstone_is_immutable_and_tampering_fails_closed() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let topic = settle_one_explicit_topic(
        &mut store,
        &fixture,
        "preference.source_tombstone_integrity",
    );
    let memory = store
        .current_memory(topic.current_memory.memory_id)
        .expect("topic memory");
    let source = memory.sources.first().expect("exact source");
    store
        .invalidate_source(&SourceDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: fixture.owner,
            source_type: source.source_type,
            source_id: source.source_id.clone(),
            source_sha256: source.source_sha256,
            occurred_at_ms: 300,
        })
        .expect("source deletion");
    let evidence =
        EvidenceStore::open(fixture.root.path().join("tombstone-evidence")).expect("evidence");
    store
        .logical_integrity_report(&evidence)
        .expect("clean tombstone integrity");
    drop(store);

    let raw = Connection::open(&fixture.path).expect("raw connection");
    assert!(
        raw.execute(
            "UPDATE source_deletion_tombstones SET memory_deleted = 9",
            [],
        )
        .is_err()
    );
    raw.execute_batch(
        "DROP TRIGGER source_deletion_tombstones_no_update;
         UPDATE source_deletion_tombstones SET memory_deleted = 9;",
    )
    .expect("deliberate tombstone corruption");
    drop(raw);

    let reopened = MemoryStore::open(&fixture.path, 2).expect("reopen store");
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn weak_automatic_candidate_expires_without_deleting_audit_history() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let (source, source_inbox) = owner_message(
        &mut store,
        &fixture,
        "I might prefer the compact diagnostic view.",
        110,
    );
    let (_, eligibility) = owner_message(&mut store, &fixture, "Continue.", 120);
    for inbox in [&source_inbox, &eligibility] {
        commit_owner_disposition(
            &mut store,
            &fixture,
            inbox,
            DispositionKind::AnswerOnly,
            121,
        );
    }
    let lease = store
        .claim_curation(CurationLeaseId::new(), EventId::new(), 200, policy())
        .expect("claim")
        .expect("lease");
    let topic = store
        .settle_curation(
            lease.lease_id,
            EventId::new(),
            &[curation_proposal(
                "preference.weak_expiry",
                CurationRelation::New,
                "Prefer compact diagnostic view.",
                source.message_id,
            )],
            &ClaimApplicability::default(),
            201,
            policy(),
        )
        .expect("candidate settlement")
        .remove(0);
    assert_eq!(
        store
            .expire_curation_candidates(1_200, policy())
            .expect("not yet expired"),
        0
    );
    assert_eq!(
        store
            .expire_curation_candidates(1_201, policy())
            .expect("expiry boundary"),
        1
    );
    assert_eq!(
        store
            .expire_curation_candidates(1_202, policy())
            .expect("idempotent expiry"),
        0
    );
    let expired_topic = store.current_topic(topic.topic_id).expect("expired topic");
    assert_eq!(expired_topic.lifecycle, MemoryLifecycle::Expired);
    let expired_memory = store
        .current_memory(topic.current_memory.memory_id)
        .expect("expired memory");
    assert_eq!(expired_memory.state.lifecycle, MemoryLifecycle::Expired);
    let raw = Connection::open(&fixture.path).expect("inspect retained history");
    let (topics, observations): (i64, i64) = raw
        .query_row(
            "SELECT
                (SELECT COUNT(*) FROM memory_topics),
                (SELECT COUNT(*) FROM topic_observations)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("history counts");
    assert_eq!((topics, observations), (1, 1));
    let evidence =
        EvidenceStore::open(fixture.root.path().join("expiry-evidence")).expect("evidence");
    store
        .logical_integrity_report(&evidence)
        .expect("expired topic integrity");
}

#[test]
fn source_invalidation_atomically_deletes_topic_recall_but_retains_history() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let topic = settle_one_explicit_topic(&mut store, &fixture, "preference.source_invalidation");
    let memory = store
        .current_memory(topic.current_memory.memory_id)
        .expect("topic memory");
    let source = memory.sources.first().expect("exact source");
    let deleted = store
        .invalidate_source(&SourceDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: fixture.owner,
            source_type: source.source_type,
            source_id: source.source_id.clone(),
            source_sha256: source.source_sha256,
            occurred_at_ms: 300,
        })
        .expect("source invalidation");
    assert_eq!((deleted.memory_rewritten, deleted.memory_deleted), (0, 1));
    let deleted_topic = store.current_topic(topic.topic_id).expect("deleted topic");
    assert_eq!(deleted_topic.lifecycle, MemoryLifecycle::Deleted);
    let deleted_memory = store
        .current_memory(topic.current_memory.memory_id)
        .expect("deleted memory");
    assert_eq!(deleted_memory.state.lifecycle, MemoryLifecycle::Deleted);
    assert!(
        store
            .retrieve_memory_exact(
                memory.memory_id,
                &fixture.scope(),
                &ClaimApplicability::default(),
                301,
            )
            .expect("deleted recall exclusion")
            .is_none()
    );
    let readmission = MemoryDraft {
        memory_id: MemoryId::new(),
        expected_prior: None,
        scope_kind: memory.scope_kind,
        scope: memory.scope.clone(),
        applicability: memory.applicability.clone(),
        kind: memory.kind,
        content: memory.content.clone(),
        sources: memory.sources.clone(),
        provenance: "attempted readmission after exact source deletion".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms: 302,
        observed_at_ms: 301,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    };
    assert!(matches!(
        store.remember_owner(&readmission, EventId::new()),
        Err(MemoryStoreError::SourceAlreadyDeleted { .. })
    ));
    let evidence =
        EvidenceStore::open(fixture.root.path().join("source-delete-evidence")).expect("evidence");
    let report = store
        .logical_integrity_report(&evidence)
        .expect("source deletion integrity");
    assert_eq!(report.memory_topics, 1);
    assert_eq!(report.topic_observations, 1);
}
