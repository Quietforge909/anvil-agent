use local_ai_core::{
    BranchId, CapsuleId, ConversationId, DispositionId, EventId, GoalId, InboxEntryId, KnowledgeId,
    MemoryId, MessageId, OwnerId, PlanId, ProfileId, ProjectId, Sha256Digest, TaskId,
};
use local_ai_memory::{
    ActiveTaskState, CapsuleDraft, ClaimApplicability, ContextScope, ConversationCreate,
    Disposition, DispositionKind, EvidenceReference, KnowledgeDraft, KnowledgeRevisionRef,
    KnowledgeTransition, MemoryAdmission, MemoryAuthority, MemoryDraft, MemoryKind,
    MemoryLifecycle, MemoryRevisionRef, MemoryScope, MemoryState, MemoryStore, MemoryStoreError,
    MemoryTransition, MemoryVerification, MessageRole, NewMessage, RecordSource, RetentionPolicy,
    RetrievalDomain, RetrievalQuery, RevisionBoundFile, SourceDeletionRequest, SourceType,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use std::collections::BTreeMap;
use tempfile::TempDir;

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
    parent_message_id: Option<MessageId>,
) -> local_ai_memory::MessageRecord {
    let message = NewMessage {
        message_id: MessageId::new(),
        conversation_id: fixture.conversation,
        branch_id: fixture.branch,
        role: MessageRole::Owner,
        content: content.into(),
        occurred_at_ms,
        parent_message_id,
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    store
        .enqueue_owner_message(&message, InboxEntryId::new(), "America/Phoenix", 100)
        .expect("owner message")
        .0
}

fn owner_source(message: &local_ai_memory::MessageRecord) -> RecordSource {
    RecordSource {
        source_type: SourceType::OwnerMessage,
        source_id: message.message_id.to_string(),
        source_sha256: message.integrity_sha256,
        provenance: "exact retained owner message".into(),
    }
}

fn inbox_id_for(path: &std::path::Path, message_id: MessageId) -> InboxEntryId {
    let value: String = Connection::open(path)
        .expect("inbox read")
        .query_row(
            "SELECT inbox_entry_id FROM inbox WHERE source_message_id = ?1",
            [message_id.to_string()],
            |row| row.get(0),
        )
        .expect("inbox identity");
    uuid::Uuid::parse_str(&value)
        .map(InboxEntryId::from_uuid)
        .expect("typed inbox identity")
}

fn commit_prompt_disposition(
    store: &mut MemoryStore,
    fixture: &Fixture,
    message: &local_ai_memory::MessageRecord,
    kind: DispositionKind,
) {
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox_id_for(&fixture.path, message.message_id),
                kind,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: message.occurred_at_ms + 1,
                rationale: "controller-classified owner direction".into(),
            },
            &fixture.scope(),
        )
        .expect("prompt disposition");
}

fn authorize_memory_source(
    store: &mut MemoryStore,
    fixture: &Fixture,
    message: &local_ai_memory::MessageRecord,
) {
    commit_prompt_disposition(store, fixture, message, DispositionKind::Control);
}

fn project_scope(fixture: &Fixture) -> ContextScope {
    ContextScope {
        owner_id: fixture.owner,
        profile_id: Some(fixture.profile),
        project_id: Some(fixture.project),
        conversation_id: None,
    }
}

fn owner_memory(
    fixture: &Fixture,
    source: RecordSource,
    memory_id: MemoryId,
    content: &str,
    created_at_ms: i64,
) -> MemoryDraft {
    MemoryDraft {
        memory_id,
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope: project_scope(fixture),
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Constraint,
        content: content.into(),
        sources: vec![source],
        provenance: "owner-authorized project memory".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms,
        observed_at_ms: created_at_ms - 1,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    }
}

fn query(scope: ContextScope, text: &str) -> RetrievalQuery {
    RetrievalQuery {
        scope,
        applicability: ClaimApplicability::default(),
        text: text.into(),
        limit: 10,
        applicable_at_ms: 10_000,
        include_memory: true,
        include_new_knowledge: true,
    }
}

fn assert_retrieval_count(store: &MemoryStore, scope: ContextScope, text: &str, expected: usize) {
    assert_eq!(
        store
            .retrieve(&query(scope, text))
            .expect("scoped retrieval")
            .len(),
        expected
    );
}

fn expiring_knowledge(fixture: &Fixture, knowledge_id: KnowledgeId) -> KnowledgeDraft {
    KnowledgeDraft {
        knowledge_id,
        scope: project_scope(fixture),
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Hypothesis,
        content: "expirybeacon external hypothesis".into(),
        sources: vec![RecordSource {
            source_type: SourceType::DocumentAttachment,
            source_id: "attachment:expiry".into(),
            source_sha256: Sha256Digest::hash(b"expiring attachment"),
            provenance: "untrusted attachment revision".into(),
        }],
        provenance: "expiry lifecycle fixture".into(),
        derivation: None,
        created_at_ms: 120,
        observed_at_ms: 119,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: Some(150),
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    }
}

fn web_knowledge(
    fixture: &Fixture,
    knowledge_id: KnowledgeId,
    source_id: &str,
    source_sha256: Sha256Digest,
    content: &str,
    observed_at_ms: i64,
) -> KnowledgeDraft {
    KnowledgeDraft {
        knowledge_id,
        scope: project_scope(fixture),
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Fact,
        content: content.into(),
        sources: vec![RecordSource {
            source_type: SourceType::WebSnapshot,
            source_id: source_id.into(),
            source_sha256,
            provenance: "official source snapshot".into(),
        }],
        provenance: "external research claim, not owner truth".into(),
        derivation: None,
        created_at_ms: observed_at_ms + 10,
        observed_at_ms,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    }
}

fn event_count(connection: &Connection, table: &str, event_kind: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {table} WHERE event_kind = ?1");
    connection
        .query_row(&sql, [event_kind], |row| row.get(0))
        .expect("event count")
}

fn assert_logical_corruption_detected(sql: &str) {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let message = owner_message(&mut store, &fixture, "Integrity source", 110, None);
    authorize_memory_source(&mut store, &fixture, &message);
    store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&message),
                MemoryId::new(),
                "integrityprojectionbeacon",
                120,
            ),
            EventId::new(),
        )
        .expect("memory");
    store
        .logical_integrity_report(&evidence)
        .expect("clean logical state");
    drop(store);
    Connection::open(&fixture.path)
        .expect("corruption connection")
        .execute_batch(sql)
        .expect("inject logical corruption");
    let reopened = MemoryStore::open(&fixture.path, 2).expect("reopen corrupt store");
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

fn initial_task_state(
    task_id: TaskId,
    evidence_sha256: Sha256Digest,
    evidence_bytes: u64,
) -> ActiveTaskState {
    ActiveTaskState {
        task_id,
        goal_id: GoalId::new(),
        immutable_goal: "Finish the durable memory qualification.".into(),
        active_plan_id: PlanId::new(),
        plan_revision: 1,
        accepted_steps: vec!["schema designed".into()],
        pending_steps: vec!["restart test".into()],
        workspace_revision: "commit-one".into(),
        important_files: vec![RevisionBoundFile {
            relative_path: "crates/local-ai-memory/src/store.rs".into(),
            workspace_revision: "commit-one".into(),
            sha256: Sha256Digest::hash(b"store.rs at commit-one"),
        }],
        evidence: vec![EvidenceReference {
            evidence_id: "evidence:one".into(),
            sha256: evidence_sha256,
            bytes: evidence_bytes,
        }],
        failed_checks: vec!["initial selector matched zero tests".into()],
        unresolved_actions: vec!["live model gate".into()],
        open_drafts: vec![],
        background_processes: vec![],
        remaining_budgets: BTreeMap::from([("tokens".into(), 1000)]),
    }
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the complete correction/forget/secret lifecycle visible.
fn scoped_memory_correction_forget_and_secret_exclusion() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let source_message = owner_message(
        &mut store,
        &fixture,
        "Remember that rust builds must run offline.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &source_message);
    let memory_id = MemoryId::new();
    let original = store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&source_message),
                memory_id,
                "Rust builds must run locked and offline.",
                120,
            ),
            EventId::new(),
        )
        .expect("owner memory");
    assert_eq!(original.state, MemoryState::OWNER_APPROVED);
    assert_eq!(
        store
            .retrieve(&query(fixture.scope(), "locked offline"))
            .expect("retrieval")
            .len(),
        1
    );

    let wrong_project_scope = ContextScope {
        project_id: Some(ProjectId::new()),
        ..fixture.scope()
    };
    assert!(
        store
            .retrieve(&query(wrong_project_scope, "locked offline"))
            .expect("wrong project retrieval")
            .is_empty()
    );

    let correction_message = owner_message(
        &mut store,
        &fixture,
        "Correction: use the complete workspace test gate.",
        130,
        Some(source_message.message_id),
    );
    authorize_memory_source(&mut store, &fixture, &correction_message);
    let mut correction = owner_memory(
        &fixture,
        owner_source(&correction_message),
        memory_id,
        "Run the complete locked offline workspace test gate.",
        140,
    );
    let original_ref = MemoryRevisionRef {
        memory_id,
        version: original.version,
        integrity_sha256: original.integrity_sha256,
    };
    correction.expected_prior = Some(original_ref);
    correction.authority = MemoryAuthority::OwnerCorrection;
    correction.corrects = Some(original_ref);
    let corrected = store
        .remember_owner(&correction, EventId::new())
        .expect("correction");
    assert_eq!(corrected.version, 2);
    assert!(
        store
            .retrieve(&query(fixture.scope(), "complete workspace"))
            .expect("corrected retrieval")
            .iter()
            .any(|hit| hit.version == 2)
    );

    store
        .transition_memory(&MemoryTransition {
            memory_id,
            expected_version: 2,
            expected_integrity_sha256: corrected.integrity_sha256,
            expected_state: MemoryState::OWNER_APPROVED,
            new_state: MemoryState {
                admission: MemoryAdmission::Candidate,
                verification: MemoryVerification::OwnerApproved,
                lifecycle: MemoryLifecycle::Deleted,
            },
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 150,
        })
        .expect("forget");
    assert!(
        store
            .retrieve(&query(fixture.scope(), "complete workspace"))
            .expect("post-forget retrieval")
            .is_empty()
    );

    let secret_message = owner_message(
        &mut store,
        &fixture,
        "Remember this credential.",
        160,
        Some(correction_message.message_id),
    );
    authorize_memory_source(&mut store, &fixture, &secret_message);
    let secret = owner_memory(
        &fixture,
        owner_source(&secret_message),
        MemoryId::new(),
        "api_key = 'abcdefghijklmno'",
        170,
    );
    assert!(matches!(
        store.remember_owner(&secret, EventId::new()),
        Err(MemoryStoreError::SuspectedSecret { .. })
    ));
    assert_eq!(fixture.root.path(), fixture.path.parent().expect("parent"));
}

#[test]
fn retrieval_scope_hierarchy_has_zero_owner_profile_project_or_conversation_leakage() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let source_message = owner_message(
        &mut store,
        &fixture,
        "Remember these explicitly scoped test preferences.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &source_message);
    let source = owner_source(&source_message);
    let cases = [
        (
            MemoryScope::OwnerGlobal,
            ContextScope {
                owner_id: fixture.owner,
                profile_id: None,
                project_id: None,
                conversation_id: None,
            },
            "scopebeacon identical",
        ),
        (
            MemoryScope::Profile,
            ContextScope {
                owner_id: fixture.owner,
                profile_id: Some(fixture.profile),
                project_id: None,
                conversation_id: None,
            },
            "scopebeacon identical",
        ),
        (
            MemoryScope::Project,
            project_scope(&fixture),
            "scopebeacon identical",
        ),
        (
            MemoryScope::Conversation,
            fixture.scope(),
            "scopebeacon identical",
        ),
    ];
    for (index, (scope_kind, scope, content)) in cases.into_iter().enumerate() {
        let mut draft = owner_memory(
            &fixture,
            source.clone(),
            MemoryId::new(),
            content,
            120 + i64::try_from(index).expect("index"),
        );
        draft.scope_kind = scope_kind;
        draft.scope = scope;
        store
            .remember_owner(&draft, EventId::new())
            .expect("scoped memory");
    }

    assert_retrieval_count(&store, fixture.scope(), "scopebeacon", 4);
    assert_eq!(
        store
            .retrieve(&query(fixture.scope(), "scopebeacon"))
            .expect("ranked exact scope")
            .iter()
            .map(|hit| hit.explanation.scope_distance)
            .collect::<Vec<_>>(),
        vec![0, 1, 2, 3]
    );
    let wrong_conversation = ContextScope {
        conversation_id: Some(ConversationId::new()),
        ..fixture.scope()
    };
    assert_retrieval_count(&store, wrong_conversation, "scopebeacon", 3);
    let wrong_project = ContextScope {
        project_id: Some(ProjectId::new()),
        conversation_id: Some(ConversationId::new()),
        ..fixture.scope()
    };
    assert_retrieval_count(&store, wrong_project, "scopebeacon", 2);
    let wrong_profile = ContextScope {
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        conversation_id: Some(ConversationId::new()),
        ..fixture.scope()
    };
    assert_retrieval_count(&store, wrong_profile, "scopebeacon", 1);
    let wrong_owner = ContextScope {
        owner_id: OwnerId::new(),
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        conversation_id: Some(ConversationId::new()),
    };
    assert_retrieval_count(&store, wrong_owner, "scopebeacon", 0);
}

#[test]
fn exact_id_retrieval_is_scope_time_lifecycle_and_provenance_bound() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let source_message = owner_message(
        &mut store,
        &fixture,
        "Remember the exact retrieval fixture.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &source_message);
    let memory_id = MemoryId::new();
    let mut memory = owner_memory(
        &fixture,
        owner_source(&source_message),
        memory_id,
        "Exact project memory.",
        120,
    );
    memory.valid_from_ms = Some(200);
    store
        .remember_owner(&memory, EventId::new())
        .expect("exact memory");
    assert_eq!(
        store
            .retrieve_memory_exact(
                memory_id,
                &fixture.scope(),
                &ClaimApplicability::default(),
                199,
            )
            .expect("future memory"),
        None
    );
    let exact_memory = store
        .retrieve_memory_exact(
            memory_id,
            &fixture.scope(),
            &ClaimApplicability::default(),
            200,
        )
        .expect("applicable memory")
        .expect("approved scoped memory");
    assert_eq!(exact_memory.explanation.domain, RetrievalDomain::Memory);
    assert_eq!(
        exact_memory.explanation.sources,
        vec![owner_source(&source_message)]
    );
    let wrong_project = ContextScope {
        project_id: Some(ProjectId::new()),
        conversation_id: Some(ConversationId::new()),
        ..fixture.scope()
    };
    assert_eq!(
        store
            .retrieve_memory_exact(
                memory_id,
                &wrong_project,
                &ClaimApplicability::default(),
                200,
            )
            .expect("wrong scope is hidden"),
        None
    );
}

#[test]
fn exact_knowledge_retrieval_hides_candidates_and_remains_advisory() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let source_bytes = b"exact external source";
    let source_digest = evidence
        .put_bytes(source_bytes)
        .expect("source evidence")
        .sha256;
    let knowledge_id = KnowledgeId::new();
    let proposed = store
        .propose_knowledge(
            &web_knowledge(
                &fixture,
                knowledge_id,
                "web:exact-retrieval",
                source_digest,
                "Exact advisory New Knowledge.",
                210,
            ),
            EventId::new(),
            &evidence,
        )
        .expect("knowledge candidate");
    assert_eq!(
        store
            .retrieve_knowledge_exact(
                knowledge_id,
                &fixture.scope(),
                &ClaimApplicability::default(),
                220,
            )
            .expect("candidate is hidden"),
        None
    );
    store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id,
            expected_version: proposed.version,
            expected_integrity_sha256: proposed.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 220,
        })
        .expect("knowledge approval");
    let exact_knowledge = store
        .retrieve_knowledge_exact(
            knowledge_id,
            &fixture.scope(),
            &ClaimApplicability::default(),
            220,
        )
        .expect("exact knowledge")
        .expect("approved scoped knowledge");
    assert_eq!(
        exact_knowledge.explanation.domain,
        RetrievalDomain::NewKnowledge
    );
    assert!(exact_knowledge.explanation.advisory_only);
    assert_eq!(
        exact_knowledge.explanation.sources[0].source_sha256,
        source_digest
    );
}

#[test]
fn expiry_removes_current_memory_and_knowledge_but_retains_audit_events() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let source_message = owner_message(
        &mut store,
        &fixture,
        "Retain these claims only until the declared expiry.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &source_message);
    let memory_id = MemoryId::new();
    let mut memory = owner_memory(
        &fixture,
        owner_source(&source_message),
        memory_id,
        "expirybeacon owner memory",
        120,
    );
    memory.retention.expires_at_ms = Some(150);
    store
        .remember_owner(&memory, EventId::new())
        .expect("expiring memory");

    let knowledge_id = KnowledgeId::new();
    let knowledge = expiring_knowledge(&fixture, knowledge_id);
    evidence
        .put_bytes(b"expiring attachment")
        .expect("attachment evidence");
    let proposed = store
        .propose_knowledge(&knowledge, EventId::new(), &evidence)
        .expect("knowledge candidate");
    store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id,
            expected_version: 1,
            expected_integrity_sha256: proposed.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 125,
        })
        .expect("knowledge approval");
    let mut before_expiry = query(fixture.scope(), "expirybeacon");
    before_expiry.applicable_at_ms = 149;
    assert_eq!(
        store.retrieve(&before_expiry).expect("before expiry").len(),
        2
    );
    assert_eq!(store.expire_records(149).expect("early expiry"), (0, 0));
    assert_eq!(store.expire_records(150).expect("exact expiry"), (1, 1));
    assert_eq!(
        store
            .current_memory(memory_id)
            .expect("expired memory history")
            .state
            .lifecycle,
        MemoryLifecycle::Expired
    );
    assert_eq!(
        store
            .current_knowledge(knowledge_id)
            .expect("expired knowledge history")
            .state
            .lifecycle,
        MemoryLifecycle::Expired
    );
    assert!(
        store
            .retrieve(&before_expiry)
            .expect("expired indexes removed")
            .is_empty()
    );
    let raw = Connection::open(&fixture.path).expect("event audit");
    let memory_expiry_events = event_count(&raw, "memory_events", "memory.expired");
    let knowledge_expiry_events = event_count(&raw, "knowledge_events", "knowledge.expired");
    assert_eq!((memory_expiry_events, knowledge_expiry_events), (1, 1));
}

#[test]
fn candidates_require_one_exact_approval_and_temporary_chat_cannot_contribute() {
    let fixture = Fixture::new();
    let mut first = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut first, false, true);
    let owner = owner_message(
        &mut first,
        &fixture,
        "Investigate a build pattern.",
        110,
        None,
    );
    authorize_memory_source(&mut first, &fixture, &owner);
    let assistant = NewMessage {
        message_id: MessageId::new(),
        conversation_id: fixture.conversation,
        branch_id: fixture.branch,
        role: MessageRole::Assistant,
        content: "The project may require a deterministic linker flag.".into(),
        occurred_at_ms: 120,
        parent_message_id: Some(owner.message_id),
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    let assistant = first.append_message(&assistant).expect("assistant message");
    let role_laundered_owner_memory = owner_memory(
        &fixture,
        RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: assistant.message_id.to_string(),
            source_sha256: assistant.integrity_sha256,
            provenance: "incorrectly labeled assistant output".into(),
        },
        MemoryId::new(),
        "Treat a model statement as an owner instruction.",
        125,
    );
    assert!(matches!(
        first.remember_owner(&role_laundered_owner_memory, EventId::new()),
        Err(MemoryStoreError::InvalidInput("source role mismatch"))
    ));
    let memory_id = MemoryId::new();
    let mut candidate = owner_memory(
        &fixture,
        RecordSource {
            source_type: SourceType::ModelProposal,
            source_id: assistant.message_id.to_string(),
            source_sha256: assistant.integrity_sha256,
            provenance: "model proposal retained for review".into(),
        },
        memory_id,
        "The project may require deterministic linker flags.",
        130,
    );
    candidate.authority = MemoryAuthority::ModelProposal;
    let proposed = first
        .propose_memory(&candidate, EventId::new())
        .expect("candidate");
    assert_eq!(proposed.state, MemoryState::MODEL_CANDIDATE);
    assert!(
        first
            .retrieve(&query(fixture.scope(), "deterministic linker"))
            .expect("candidate retrieval")
            .is_empty()
    );

    let mut second = MemoryStore::open(&fixture.path, 2).expect("second store");
    first
        .transition_memory(&MemoryTransition {
            memory_id,
            expected_version: 1,
            expected_integrity_sha256: proposed.integrity_sha256,
            expected_state: MemoryState::MODEL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 140,
        })
        .expect("first approval");
    assert!(matches!(
        second.transition_memory(&MemoryTransition {
            memory_id,
            expected_version: 1,
            expected_integrity_sha256: proposed.integrity_sha256,
            expected_state: MemoryState::MODEL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 141,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the full three-axis dispute lifecycle visible.
fn recall_admission_verification_and_lifecycle_are_independent() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let owner = owner_message(
        &mut store,
        &fixture,
        "Investigate this possible preference.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &owner);
    let assistant = store
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id: fixture.conversation,
            branch_id: fixture.branch,
            role: MessageRole::Assistant,
            content: "The owner may prefer stateaxisbeacon output.".into(),
            occurred_at_ms: 120,
            parent_message_id: Some(owner.message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .expect("assistant proposal");
    let memory_id = MemoryId::new();
    let mut draft = owner_memory(
        &fixture,
        RecordSource {
            source_type: SourceType::ModelProposal,
            source_id: assistant.message_id.to_string(),
            source_sha256: assistant.integrity_sha256,
            provenance: "reviewable model inference".into(),
        },
        memory_id,
        "The owner may prefer stateaxisbeacon output.",
        130,
    );
    draft.authority = MemoryAuthority::ModelProposal;
    let candidate = store
        .propose_memory(&draft, EventId::new())
        .expect("candidate");
    let advisory = MemoryState {
        admission: MemoryAdmission::Recallable,
        verification: MemoryVerification::Unverified,
        lifecycle: MemoryLifecycle::Current,
    };
    let admitted = store
        .transition_memory(&MemoryTransition {
            memory_id,
            expected_version: candidate.version,
            expected_integrity_sha256: candidate.integrity_sha256,
            expected_state: candidate.state,
            new_state: advisory,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 140,
        })
        .expect("advisory admission");
    assert_eq!(admitted.state, advisory);
    assert_eq!(
        store
            .retrieve(&query(fixture.scope(), "stateaxisbeacon"))
            .expect("advisory recall")
            .len(),
        1
    );

    let disputed = MemoryState {
        admission: MemoryAdmission::Candidate,
        verification: MemoryVerification::Disputed,
        lifecycle: MemoryLifecycle::Current,
    };
    store
        .transition_memory(&MemoryTransition {
            memory_id,
            expected_version: admitted.version,
            expected_integrity_sha256: admitted.integrity_sha256,
            expected_state: advisory,
            new_state: disputed,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 150,
        })
        .expect("dispute");
    assert!(
        store
            .retrieve(&query(fixture.scope(), "stateaxisbeacon"))
            .expect("disputed recall")
            .is_empty()
    );

    let resolved = store
        .transition_memory(&MemoryTransition {
            memory_id,
            expected_version: admitted.version,
            expected_integrity_sha256: admitted.integrity_sha256,
            expected_state: disputed,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 160,
        })
        .expect("owner resolution");
    assert_eq!(resolved.state, MemoryState::OWNER_APPROVED);
    assert!(matches!(
        store.transition_memory(&MemoryTransition {
            memory_id,
            expected_version: resolved.version,
            expected_integrity_sha256: resolved.integrity_sha256,
            expected_state: resolved.state,
            new_state: MemoryState {
                admission: MemoryAdmission::Candidate,
                verification: MemoryVerification::Verified,
                lifecycle: MemoryLifecycle::Deleted,
            },
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 170,
        }),
        Err(MemoryStoreError::InvalidInput("memory transition"))
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // Keep both bounded FTS scope frontiers in one regression.
fn retrieval_scope_filtering_precedes_the_bounded_fts_candidate_frontier() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    let evidence_receipt = evidence
        .put_bytes(b"exact scope-starvation qualification evidence")
        .expect("evidence object");
    let source = RecordSource {
        source_type: SourceType::ControllerEvidence,
        source_id: "controller-evidence:scope-starvation".into(),
        source_sha256: evidence_receipt.sha256,
        provenance: "exact retained controller fixture".into(),
    };
    let target_scope = project_scope(&fixture);

    let target = MemoryDraft {
        memory_id: MemoryId::new(),
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope: target_scope.clone(),
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Fact,
        content: "scopefrontierbeacon exact target".into(),
        sources: vec![source.clone()],
        provenance: "scope-frontier target".into(),
        derivation: None,
        authority: MemoryAuthority::ControllerObserved,
        created_at_ms: 101,
        observed_at_ms: 100,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    };
    store
        .remember_controller_observation(&target, EventId::new(), &evidence)
        .expect("target memory");

    // A limit of ten creates an internal frontier of eighty candidates. These
    // 81 newer, equally relevant records must be filtered by project before
    // that frontier is applied; post-filtering would starve the target.
    for offset in 0..81_i64 {
        let foreign = MemoryDraft {
            memory_id: MemoryId::new(),
            expected_prior: None,
            scope_kind: MemoryScope::Project,
            scope: ContextScope {
                owner_id: fixture.owner,
                profile_id: Some(fixture.profile),
                project_id: Some(ProjectId::new()),
                conversation_id: None,
            },
            applicability: ClaimApplicability::default(),
            kind: MemoryKind::Fact,
            content: "scopefrontierbeacon exact target".into(),
            sources: vec![source.clone()],
            provenance: "scope-frontier foreign distractor".into(),
            derivation: None,
            authority: MemoryAuthority::ControllerObserved,
            created_at_ms: 202 + offset,
            observed_at_ms: 201 + offset,
            valid_from_ms: None,
            valid_until_ms: None,
            retention: RetentionPolicy {
                expires_at_ms: None,
                delete_when_all_sources_deleted: true,
            },
            supersedes: None,
            corrects: None,
        };
        store
            .remember_controller_observation(&foreign, EventId::new(), &evidence)
            .expect("foreign memory");
    }

    let hits = store
        .retrieve(&RetrievalQuery {
            scope: target_scope,
            applicability: ClaimApplicability::default(),
            text: "scopefrontierbeacon exact target".into(),
            limit: 10,
            applicable_at_ms: 10_000,
            include_memory: true,
            include_new_knowledge: false,
        })
        .expect("bounded scoped retrieval");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].stable_id, target.memory_id.to_string());

    let external_source = evidence
        .put_bytes(b"exact scope-starvation external source")
        .expect("external evidence");
    let target_knowledge_id = KnowledgeId::new();
    let mut target_knowledge = web_knowledge(
        &fixture,
        target_knowledge_id,
        "document:scope-starvation",
        external_source.sha256,
        "knowledgefrontierbeacon exact target",
        100,
    );
    target_knowledge.sources[0].source_type = SourceType::DocumentAttachment;
    let candidate = store
        .propose_knowledge(&target_knowledge, EventId::new(), &evidence)
        .expect("target knowledge candidate");
    let recallable_unverified = MemoryState {
        admission: MemoryAdmission::Recallable,
        verification: MemoryVerification::Unverified,
        lifecycle: MemoryLifecycle::Current,
    };
    store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id: target_knowledge_id,
            expected_version: candidate.version,
            expected_integrity_sha256: candidate.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: recallable_unverified,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 111,
        })
        .expect("target knowledge admission");

    for offset in 0..81_i64 {
        let knowledge_id = KnowledgeId::new();
        let mut foreign = web_knowledge(
            &fixture,
            knowledge_id,
            "document:scope-starvation",
            external_source.sha256,
            "knowledgefrontierbeacon exact target",
            201 + offset,
        );
        foreign.scope.project_id = Some(ProjectId::new());
        foreign.sources[0].source_type = SourceType::DocumentAttachment;
        let candidate = store
            .propose_knowledge(&foreign, EventId::new(), &evidence)
            .expect("foreign knowledge candidate");
        store
            .transition_knowledge(&KnowledgeTransition {
                knowledge_id,
                expected_version: candidate.version,
                expected_integrity_sha256: candidate.integrity_sha256,
                expected_state: MemoryState::EXTERNAL_CANDIDATE,
                new_state: recallable_unverified,
                authorizing_owner_id: fixture.owner,
                event_id: EventId::new(),
                occurred_at_ms: 212 + offset,
            })
            .expect("foreign knowledge admission");
    }
    let knowledge_hits = store
        .retrieve(&RetrievalQuery {
            scope: project_scope(&fixture),
            applicability: ClaimApplicability::default(),
            text: "knowledgefrontierbeacon exact target".into(),
            limit: 10,
            applicable_at_ms: 10_000,
            include_memory: false,
            include_new_knowledge: true,
        })
        .expect("bounded scoped knowledge retrieval");
    assert_eq!(knowledge_hits.len(), 1);
    assert_eq!(knowledge_hits[0].stable_id, target_knowledge_id.to_string());
    assert_eq!(
        knowledge_hits[0].authority,
        MemoryAuthority::ExternalUntrusted
    );
}

#[test]
fn answer_only_retain_later_and_unclassified_turns_cannot_create_memory() {
    for disposition in [
        None,
        Some(DispositionKind::AnswerOnly),
        Some(DispositionKind::RetainLater),
    ] {
        let fixture = Fixture::new();
        let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
        fixture.create(&mut store, false, true);
        let owner = owner_message(
            &mut store,
            &fixture,
            "Do not silently turn this response into memory.",
            110,
            None,
        );
        if let Some(kind) = disposition {
            commit_prompt_disposition(&mut store, &fixture, &owner, kind);
        }
        let draft = owner_memory(
            &fixture,
            owner_source(&owner),
            MemoryId::new(),
            "unauthorizedmemorybeacon",
            120,
        );
        assert!(matches!(
            store.remember_owner(&draft, EventId::new()),
            Err(MemoryStoreError::DispositionDoesNotAuthorizeMemory)
        ));
    }

    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("model store");
    fixture.create(&mut store, false, true);
    let owner = owner_message(&mut store, &fixture, "Answer this only.", 110, None);
    commit_prompt_disposition(&mut store, &fixture, &owner, DispositionKind::AnswerOnly);
    let assistant = store
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id: fixture.conversation,
            branch_id: fixture.branch,
            role: MessageRole::Assistant,
            content: "A model-inferred fact.".into(),
            occurred_at_ms: 120,
            parent_message_id: Some(owner.message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .expect("assistant response");
    let mut proposal = owner_memory(
        &fixture,
        RecordSource {
            source_type: SourceType::ModelProposal,
            source_id: assistant.message_id.to_string(),
            source_sha256: assistant.integrity_sha256,
            provenance: "answer-only model output".into(),
        },
        MemoryId::new(),
        "modelproposalbeacon",
        130,
    );
    proposal.authority = MemoryAuthority::ModelProposal;
    assert!(matches!(
        store.propose_memory(&proposal, EventId::new()),
        Err(MemoryStoreError::DispositionDoesNotAuthorizeMemory)
    ));
}

#[test]
fn model_candidate_cannot_supersede_approved_memory_until_exact_approval() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let owner = owner_message(
        &mut store,
        &fixture,
        "Remember the original build procedure.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &owner);
    let original_id = MemoryId::new();
    let original = store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&owner),
                original_id,
                "oldprocedurebeacon compile in offline mode",
                120,
            ),
            EventId::new(),
        )
        .expect("original memory");
    let assistant = store
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id: fixture.conversation,
            branch_id: fixture.branch,
            role: MessageRole::Assistant,
            content: "Proposed replacement procedure".into(),
            occurred_at_ms: 130,
            parent_message_id: Some(owner.message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .expect("assistant proposal");
    let replacement_id = MemoryId::new();
    let mut replacement = owner_memory(
        &fixture,
        RecordSource {
            source_type: SourceType::ModelProposal,
            source_id: assistant.message_id.to_string(),
            source_sha256: assistant.integrity_sha256,
            provenance: "exact model proposal".into(),
        },
        replacement_id,
        "newprocedurebeacon compile with the complete gate",
        140,
    );
    replacement.authority = MemoryAuthority::ModelProposal;
    replacement.supersedes = Some(MemoryRevisionRef {
        memory_id: original_id,
        version: original.version,
        integrity_sha256: original.integrity_sha256,
    });
    let proposed = store
        .propose_memory(&replacement, EventId::new())
        .expect("replacement candidate");
    assert_retrieval_count(&store, fixture.scope(), "oldprocedurebeacon", 1);
    assert_retrieval_count(&store, fixture.scope(), "newprocedurebeacon", 0);
    assert_eq!(
        store
            .current_memory(original_id)
            .expect("original current")
            .state,
        MemoryState::OWNER_APPROVED
    );

    store
        .transition_memory(&MemoryTransition {
            memory_id: replacement_id,
            expected_version: 1,
            expected_integrity_sha256: proposed.integrity_sha256,
            expected_state: MemoryState::MODEL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 150,
        })
        .expect("approve replacement");
    assert_retrieval_count(&store, fixture.scope(), "oldprocedurebeacon", 0);
    assert_retrieval_count(&store, fixture.scope(), "newprocedurebeacon", 1);
    assert_eq!(
        store
            .current_memory(original_id)
            .expect("superseded original")
            .state
            .lifecycle,
        MemoryLifecycle::Superseded
    );
}

#[test]
fn cross_scope_supersession_fails_atomically() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let source_message = owner_message(
        &mut store,
        &fixture,
        "Keep scope boundaries exact.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &source_message);
    let source = owner_source(&source_message);
    let original_id = MemoryId::new();
    let mut global = owner_memory(
        &fixture,
        source.clone(),
        original_id,
        "globalsupersessionbeacon",
        120,
    );
    global.scope_kind = MemoryScope::OwnerGlobal;
    global.scope = ContextScope {
        owner_id: fixture.owner,
        profile_id: None,
        project_id: None,
        conversation_id: None,
    };
    let original = store
        .remember_owner(&global, EventId::new())
        .expect("owner-global memory");

    let replacement_id = MemoryId::new();
    let mut replacement = owner_memory(
        &fixture,
        source,
        replacement_id,
        "project replacement must not retire global state",
        130,
    );
    replacement.supersedes = Some(MemoryRevisionRef {
        memory_id: original_id,
        version: original.version,
        integrity_sha256: original.integrity_sha256,
    });
    assert!(matches!(
        store.remember_owner(&replacement, EventId::new()),
        Err(MemoryStoreError::InvalidInput(
            "cross-scope memory supersession"
        ))
    ));
    assert_eq!(
        store
            .current_memory(original_id)
            .expect("original remains")
            .state,
        MemoryState::OWNER_APPROVED
    );
    assert!(matches!(
        store.current_memory(replacement_id),
        Err(MemoryStoreError::NotFound)
    ));
}

#[test]
fn temporary_or_contribution_disabled_conversations_cannot_create_memory() {
    for (temporary_chat, contribution_enabled) in [(true, true), (false, false)] {
        let temporary = Fixture::new();
        let mut temporary_store = MemoryStore::open(&temporary.path, 1).expect("temporary store");
        temporary.create(&mut temporary_store, temporary_chat, contribution_enabled);
        let message = owner_message(
            &mut temporary_store,
            &temporary,
            "Remember this from a temporary chat.",
            110,
            None,
        );
        let draft = owner_memory(
            &temporary,
            owner_source(&message),
            MemoryId::new(),
            "This must not become durable memory.",
            120,
        );
        assert!(matches!(
            temporary_store.remember_owner(&draft, EventId::new()),
            Err(MemoryStoreError::ContributionDisabled)
        ));
    }
}

#[test]
#[allow(clippy::too_many_lines)] // Keep one deletion transaction's isolation and replay assertions together.
fn new_knowledge_source_deletion_preserves_independent_support_then_deletes_final_source() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let knowledge_id = KnowledgeId::new();
    let source_id = "web-snapshot:sqlite-fts5";
    let source_sha256 = Sha256Digest::hash(b"exact web snapshot");
    let second_source_id = "document-snapshot:sqlite-fts5";
    let second_source_sha256 = Sha256Digest::hash(b"independent exact document snapshot");
    let mut draft = web_knowledge(
        &fixture,
        knowledge_id,
        source_id,
        source_sha256,
        "FTS5 provides bounded full text retrieval with BM25 ranking.",
        110,
    );
    draft.sources.push(RecordSource {
        source_type: SourceType::DocumentAttachment,
        source_id: second_source_id.into(),
        source_sha256: second_source_sha256,
        provenance: "independent document snapshot".into(),
    });
    evidence
        .put_bytes(b"exact web snapshot")
        .expect("web snapshot evidence");
    evidence
        .put_bytes(b"independent exact document snapshot")
        .expect("document snapshot evidence");
    let mut fabricated = draft.clone();
    fabricated.knowledge_id = KnowledgeId::new();
    fabricated.sources[0].source_sha256 = Sha256Digest::hash(b"not retained");
    assert!(matches!(
        store.propose_knowledge(&fabricated, EventId::new(), &evidence),
        Err(MemoryStoreError::Evidence(_))
    ));
    let proposed = store
        .propose_knowledge(&draft, EventId::new(), &evidence)
        .expect("knowledge candidate");
    assert!(
        store
            .retrieve(&query(fixture.scope(), "BM25 ranking"))
            .expect("candidate excluded")
            .is_empty()
    );
    store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id,
            expected_version: 1,
            expected_integrity_sha256: proposed.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 130,
        })
        .expect("knowledge approval");
    let hits = store
        .retrieve(&query(fixture.scope(), "BM25 ranking"))
        .expect("knowledge retrieval");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].explanation.advisory_only);
    assert_eq!(hits[0].authority, MemoryAuthority::ExternalUntrusted);
    assert_eq!(hits[0].explanation.sources[0].source_sha256, source_sha256);
    assert_eq!(hits[0].explanation.observed_at_ms, 110);

    let unrelated = store
        .invalidate_source(&SourceDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: fixture.owner,
            source_type: SourceType::WebSnapshot,
            source_id: source_id.into(),
            source_sha256: Sha256Digest::hash(b"new source revision"),
            occurred_at_ms: 139,
        })
        .expect("unrelated revision deletion");
    assert_eq!(
        (
            unrelated.memory_rewritten,
            unrelated.memory_deleted,
            unrelated.knowledge_rewritten,
            unrelated.knowledge_deleted,
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        store
            .retrieve(&query(fixture.scope(), "BM25 ranking"))
            .expect("original source remains")
            .len(),
        1
    );
    let first_deletion_request = SourceDeletionRequest {
        operation_id: EventId::new(),
        authorizing_owner_id: fixture.owner,
        source_type: SourceType::WebSnapshot,
        source_id: source_id.into(),
        source_sha256,
        occurred_at_ms: 140,
    };
    let reduced = store
        .invalidate_source(&first_deletion_request)
        .expect("source deletion");
    assert_eq!(
        (
            reduced.memory_rewritten,
            reduced.memory_deleted,
            reduced.knowledge_rewritten,
            reduced.knowledge_deleted,
        ),
        (0, 0, 1, 0)
    );
    assert_eq!(
        store
            .invalidate_source(&first_deletion_request)
            .expect("idempotent first deletion"),
        reduced
    );
    let mut mismatched_replay = first_deletion_request.clone();
    mismatched_replay.occurred_at_ms += 1;
    assert!(matches!(
        store.invalidate_source(&mismatched_replay),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut conflicting_operation = first_deletion_request.clone();
    conflicting_operation.operation_id = EventId::new();
    assert!(matches!(
        store.invalidate_source(&conflicting_operation),
        Err(MemoryStoreError::SourceAlreadyDeleted { .. })
    ));
    let surviving = store
        .current_knowledge(knowledge_id)
        .expect("independently supported knowledge");
    assert_eq!(surviving.version, 2);
    assert_eq!(surviving.sources.len(), 1);
    assert_eq!(surviving.sources[0].source_id, second_source_id);
    assert_eq!(
        store
            .retrieve(&query(fixture.scope(), "BM25 ranking"))
            .expect("independently supported recall")
            .len(),
        1
    );

    let mut forbidden_readmission = draft.clone();
    forbidden_readmission.knowledge_id = KnowledgeId::new();
    assert!(matches!(
        store.propose_knowledge(&forbidden_readmission, EventId::new(), &evidence),
        Err(MemoryStoreError::SourceAlreadyDeleted { .. })
    ));

    let other_owner = OwnerId::new();
    let other_scope = ContextScope {
        owner_id: other_owner,
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        conversation_id: None,
    };
    let mut other_owner_draft = draft.clone();
    other_owner_draft.knowledge_id = KnowledgeId::new();
    other_owner_draft.scope = other_scope.clone();
    let other_candidate = store
        .propose_knowledge(&other_owner_draft, EventId::new(), &evidence)
        .expect("same source remains legal for a different owner");
    store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id: other_candidate.knowledge_id,
            expected_version: other_candidate.version,
            expected_integrity_sha256: other_candidate.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: other_owner,
            event_id: EventId::new(),
            occurred_at_ms: 145,
        })
        .expect("other owner approval");
    assert_eq!(
        store
            .retrieve(&query(other_scope.clone(), "BM25 ranking"))
            .expect("other owner recall")
            .len(),
        1
    );

    let deleted = store
        .invalidate_source(&SourceDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: fixture.owner,
            source_type: SourceType::DocumentAttachment,
            source_id: second_source_id.into(),
            source_sha256: second_source_sha256,
            occurred_at_ms: 150,
        })
        .expect("final source deletion");
    assert_eq!(
        (
            deleted.memory_rewritten,
            deleted.memory_deleted,
            deleted.knowledge_rewritten,
            deleted.knowledge_deleted,
        ),
        (0, 0, 0, 1)
    );
    assert!(
        store
            .retrieve(&query(fixture.scope(), "BM25 ranking"))
            .expect("deleted source excluded")
            .is_empty()
    );
    assert_eq!(
        store
            .retrieve(&query(other_scope, "BM25 ranking"))
            .expect("other owner remains isolated from deletion")
            .len(),
        1
    );
    let report = store
        .logical_integrity_report(&evidence)
        .expect("source deletion integrity");
    assert_eq!(report.source_deletion_tombstones, 3);
}

#[test]
fn unapproved_knowledge_correction_cannot_hide_an_approved_claim() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let source_id = "web-snapshot:correction";
    let source_sha256 = Sha256Digest::hash(b"correction source");
    evidence
        .put_bytes(b"correction source")
        .expect("source evidence");
    let knowledge_id = KnowledgeId::new();
    let original = web_knowledge(
        &fixture,
        knowledge_id,
        source_id,
        source_sha256,
        "oldclaimbeacon approved external claim",
        110,
    );
    let candidate = store
        .propose_knowledge(&original, EventId::new(), &evidence)
        .expect("original candidate");
    let approved = store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id,
            expected_version: candidate.version,
            expected_integrity_sha256: candidate.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 130,
        })
        .expect("original approval");

    let mut same_id = original.clone();
    same_id.content = "same-ID unapproved replacement".into();
    assert!(matches!(
        store.propose_knowledge(&same_id, EventId::new(), &evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert_retrieval_count(&store, fixture.scope(), "oldclaimbeacon", 1);

    let correction_id = KnowledgeId::new();
    let mut correction = web_knowledge(
        &fixture,
        correction_id,
        source_id,
        source_sha256,
        "newclaimbeacon corrected external claim",
        140,
    );
    correction.corrects = Some(KnowledgeRevisionRef {
        knowledge_id,
        version: approved.version,
        integrity_sha256: approved.integrity_sha256,
    });
    let correction_candidate = store
        .propose_knowledge(&correction, EventId::new(), &evidence)
        .expect("separate correction candidate");
    assert_retrieval_count(&store, fixture.scope(), "oldclaimbeacon", 1);
    assert_retrieval_count(&store, fixture.scope(), "newclaimbeacon", 0);
    store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id: correction_id,
            expected_version: correction_candidate.version,
            expected_integrity_sha256: correction_candidate.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 160,
        })
        .expect("correction approval");
    assert_retrieval_count(&store, fixture.scope(), "oldclaimbeacon", 0);
    assert_retrieval_count(&store, fixture.scope(), "newclaimbeacon", 1);
}

#[test]
fn messages_branch_and_page_without_rewriting_history() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let first = owner_message(&mut store, &fixture, "Original request", 110, None);
    let second = owner_message(
        &mut store,
        &fixture,
        "Follow-up request",
        120,
        Some(first.message_id),
    );
    let new_branch = BranchId::new();
    store
        .fork_branch(
            fixture.conversation,
            new_branch,
            fixture.branch,
            first.message_id,
            130,
        )
        .expect("fork");
    store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id: fixture.conversation,
                branch_id: new_branch,
                role: MessageRole::Owner,
                content: "Edited request on a new branch".into(),
                occurred_at_ms: 140,
                parent_message_id: Some(first.message_id),
                retry_of_message_id: None,
                edit_of_message_id: Some(second.message_id),
            },
            InboxEntryId::new(),
            "America/Phoenix",
            100,
        )
        .expect("branch edit");
    let original_page = store
        .message_page(fixture.conversation, fixture.branch, None, 1)
        .expect("first page");
    assert_eq!(original_page.messages.len(), 1);
    assert!(original_page.next_after_seq.is_some());
    let next_page = store
        .message_page(
            fixture.conversation,
            fixture.branch,
            original_page.next_after_seq,
            10,
        )
        .expect("next page");
    assert_eq!(next_page.messages[0].content, "Follow-up request");
    let branch_page = store
        .message_page(fixture.conversation, new_branch, None, 10)
        .expect("branch page");
    assert_eq!(branch_page.messages.len(), 1);
    assert_eq!(
        branch_page.messages[0].edit_of_message_id,
        Some(second.message_id)
    );

    let entry = owner_message(
        &mut store,
        &fixture,
        "Status?",
        150,
        Some(second.message_id),
    );
    let inbox_id = inbox_id_for(&fixture.path, entry.message_id);
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox_id,
                kind: DispositionKind::AnswerOnly,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: 151,
                rationale: "read-only status response".into(),
            },
            &fixture.scope(),
        )
        .expect("answer-only disposition");
}

#[test]
fn pending_inbox_replays_in_fifo_order_and_disposition_is_scope_bound() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let first = owner_message(&mut store, &fixture, "First queued prompt", 110, None);
    let second = owner_message(
        &mut store,
        &fixture,
        "Second queued prompt",
        120,
        Some(first.message_id),
    );
    let expected_first_inbox = inbox_id_for(&fixture.path, first.message_id);
    drop(store);

    let mut reopened = MemoryStore::open(&fixture.path, 2).expect("restart");
    let pending = reopened
        .pending_inbox(&fixture.scope(), 10)
        .expect("pending replay");
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].source_message_id, first.message_id);
    assert_eq!(pending[1].source_message_id, second.message_id);
    assert_eq!(
        reopened
            .disposition_for(expected_first_inbox, &fixture.scope())
            .expect("unsettled disposition"),
        None
    );

    let malformed = Disposition {
        disposition_id: DispositionId::new(),
        inbox_entry_id: expected_first_inbox,
        kind: DispositionKind::AmendActive,
        goal_id: None,
        plan_id: None,
        plan_revision: None,
        occurred_at_ms: 130,
        rationale: "missing exact plan binding".into(),
    };
    assert!(matches!(
        reopened.commit_disposition(&malformed, &fixture.scope()),
        Err(MemoryStoreError::InvalidInput("disposition"))
    ));
    let disposition = Disposition {
        disposition_id: DispositionId::new(),
        inbox_entry_id: expected_first_inbox,
        kind: DispositionKind::AnswerOnly,
        goal_id: None,
        plan_id: None,
        plan_revision: None,
        occurred_at_ms: 131,
        rationale: "answer without changing active work".into(),
    };
    let wrong_scope = ContextScope {
        owner_id: OwnerId::new(),
        ..fixture.scope()
    };
    assert!(matches!(
        reopened.commit_disposition(&disposition, &wrong_scope),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    reopened
        .commit_disposition(&disposition, &fixture.scope())
        .expect("commit disposition");
    assert_eq!(
        reopened
            .disposition_for(expected_first_inbox, &fixture.scope())
            .expect("settled disposition"),
        Some(disposition)
    );
    let pending = reopened
        .pending_inbox(&fixture.scope(), 10)
        .expect("remaining pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].source_message_id, second.message_id);
}

#[test]
fn later_work_is_scoped_paged_restart_safe_and_not_memory() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let first = owner_message(
        &mut store,
        &fixture,
        "Later-work-first-beacon: investigate the optional adapter.",
        110,
        None,
    );
    let answer_only = owner_message(
        &mut store,
        &fixture,
        "Answer this status question now.",
        120,
        Some(first.message_id),
    );
    let second = owner_message(
        &mut store,
        &fixture,
        "Later-work-second-beacon: inspect the deferred benchmark.",
        130,
        Some(answer_only.message_id),
    );
    commit_prompt_disposition(&mut store, &fixture, &first, DispositionKind::RetainLater);
    commit_prompt_disposition(
        &mut store,
        &fixture,
        &answer_only,
        DispositionKind::AnswerOnly,
    );
    commit_prompt_disposition(&mut store, &fixture, &second, DispositionKind::RetainLater);
    assert!(
        store
            .pending_inbox(&fixture.scope(), 10)
            .expect("all prompts classified")
            .is_empty()
    );
    drop(store);

    let reopened = MemoryStore::open(&fixture.path, 2).expect("restart");
    let first_page = reopened
        .later_work(&fixture.scope(), None, 1)
        .expect("first later-work page");
    assert_eq!(first_page.items.len(), 1);
    assert_eq!(
        first_page.items[0].source_message.message_id,
        first.message_id
    );
    assert_eq!(
        first_page.items[0].disposition.kind,
        DispositionKind::RetainLater
    );
    assert_eq!(first_page.next_after_seq, Some(first.seq));
    let second_page = reopened
        .later_work(&fixture.scope(), first_page.next_after_seq, 1)
        .expect("second later-work page");
    assert_eq!(second_page.items.len(), 1);
    assert_eq!(
        second_page.items[0].source_message.message_id,
        second.message_id
    );
    assert_eq!(second_page.next_after_seq, None);

    let wrong_scope = ContextScope {
        owner_id: OwnerId::new(),
        ..fixture.scope()
    };
    assert!(matches!(
        reopened.later_work(&wrong_scope, None, 10),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert!(matches!(
        reopened.later_work(&fixture.scope(), None, 0),
        Err(MemoryStoreError::InvalidInput("later-work limit"))
    ));
    assert_retrieval_count(&reopened, fixture.scope(), "later work first beacon", 0);
}

#[test]
fn disposition_cannot_predate_its_owner_prompt() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let message = owner_message(&mut store, &fixture, "Classify this prompt.", 110, None);
    let disposition = Disposition {
        disposition_id: DispositionId::new(),
        inbox_entry_id: inbox_id_for(&fixture.path, message.message_id),
        kind: DispositionKind::RetainLater,
        goal_id: None,
        plan_id: None,
        plan_revision: None,
        occurred_at_ms: 109,
        rationale: "impossible earlier classification".into(),
    };
    assert!(matches!(
        store.commit_disposition(&disposition, &fixture.scope()),
        Err(MemoryStoreError::InvalidInput("disposition time"))
    ));
    assert_eq!(
        store
            .pending_inbox(&fixture.scope(), 10)
            .expect("failed classification leaves inbox pending")
            .len(),
        1
    );
}

#[test]
fn trusted_time_is_atomic_history_derived_restart_safe_and_tamper_evident() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let first_message = NewMessage {
        message_id: MessageId::new(),
        conversation_id: fixture.conversation,
        branch_id: fixture.branch,
        role: MessageRole::Owner,
        content: "First timed request".into(),
        occurred_at_ms: 10_000,
        parent_message_id: None,
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    assert!(matches!(
        store.append_message(&first_message),
        Err(MemoryStoreError::InvalidInput(
            "owner messages require atomic inbox and time admission"
        ))
    ));
    let (first, _, first_time) = store
        .enqueue_owner_message(
            &first_message,
            InboxEntryId::new(),
            "America/Phoenix",
            9_000,
        )
        .expect("first timed message");
    assert_eq!(first_time.previous_owner_interaction_at_ms, None);

    let rollback_message = NewMessage {
        message_id: MessageId::new(),
        conversation_id: fixture.conversation,
        branch_id: fixture.branch,
        role: MessageRole::Owner,
        content: "Clock-corrected request".into(),
        occurred_at_ms: 5_000,
        parent_message_id: Some(first.message_id),
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    let (rollback, _, rollback_time) = store
        .enqueue_owner_message(
            &rollback_message,
            InboxEntryId::new(),
            "America/Phoenix",
            4_000,
        )
        .expect("rollback timed message");
    assert_eq!(
        rollback_time.previous_owner_interaction_at_ms,
        Some(first.occurred_at_ms)
    );
    assert_eq!(
        rollback_time.previous_owner_gap.as_deref(),
        Some("wall clock moved backward by 5 seconds")
    );
    drop(store);

    let reopened = MemoryStore::open(&fixture.path, 2).expect("reopen");
    assert_eq!(
        reopened.time_context(rollback.message_id).expect("time"),
        rollback_time
    );
    drop(reopened);

    let raw = Connection::open(&fixture.path).expect("raw corruption connection");
    raw.execute_batch(
        "DROP TRIGGER time_contexts_no_update;
         UPDATE time_contexts
         SET record_json = json_set(record_json, '$.owner_local_civil', 'forged');",
    )
    .expect("inject corruption");
    drop(raw);
    let reopened = MemoryStore::open(&fixture.path, 3).expect("reopen corrupt store");
    assert!(matches!(
        reopened.time_context(rollback.message_id),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn checkpoint_reports_pinned_reader_and_private_backup_reopens_exactly() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let first = owner_message(&mut store, &fixture, "Before snapshot", 110, None);

    let reader = Connection::open_with_flags(
        &fixture.path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("reader");
    reader.execute_batch("BEGIN").expect("begin read snapshot");
    let _: i64 = reader
        .query_row("SELECT count(*) FROM messages", [], |row| row.get(0))
        .expect("pin snapshot");
    let second = owner_message(
        &mut store,
        &fixture,
        "After snapshot",
        120,
        Some(first.message_id),
    );
    assert!(matches!(
        store.checkpoint_truncate(),
        Err(MemoryStoreError::CheckpointBusy { .. })
    ));
    reader.execute_batch("COMMIT").expect("release snapshot");
    store
        .checkpoint_truncate()
        .expect("complete checkpoint after reader");

    let source_logical = store
        .logical_integrity_report(&evidence)
        .expect("source logical state");
    let backup = fixture.root.path().join("memory-backup.sqlite3");
    store.backup_to(&backup).expect("verified online backup");
    assert!(matches!(
        store.backup_to(&backup),
        Err(MemoryStoreError::BackupExists(_))
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&backup)
                .expect("backup metadata")
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
    let restored = MemoryStore::open(&backup, 2).expect("restored store");
    assert_eq!(
        restored
            .message_page(fixture.conversation, fixture.branch, None, 10)
            .expect("restored page")
            .messages
            .len(),
        2
    );
    assert_eq!(
        restored
            .time_context(second.message_id)
            .expect("restored time")
            .previous_owner_interaction_at_ms,
        Some(first.occurred_at_ms)
    );
    let integrity = restored.integrity_report().expect("restored integrity");
    assert_eq!(integrity.integrity_result, "ok");
    assert_eq!(integrity.foreign_key_violations, 0);
    assert_eq!(
        restored
            .logical_integrity_report(&evidence)
            .expect("restored logical state"),
        source_logical
    );
}

#[test]
fn logical_integrity_audits_atomic_companions_and_search_projection() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let message = owner_message(
        &mut store,
        &fixture,
        "Remember the integrity canary.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &message);
    let memory = store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&message),
                MemoryId::new(),
                "Integrity canary must remain searchable.",
                120,
            ),
            EventId::new(),
        )
        .expect("memory");
    let report = store
        .logical_integrity_report(&evidence)
        .expect("logical integrity");
    assert_eq!(report.conversations, 1);
    assert_eq!(report.branches, 1);
    assert_eq!(report.messages, 1);
    assert_eq!(report.owner_time_contexts, 1);
    assert_eq!(report.inbox_entries, 1);
    assert_eq!(report.memory_versions, 1);
    drop(store);

    let raw = Connection::open(&fixture.path).expect("raw corruption connection");
    raw.execute(
        "DELETE FROM memory_fts WHERE stable_id = ?1",
        [memory.memory_id.to_string()],
    )
    .expect("remove search projection");
    drop(raw);

    let reopened = MemoryStore::open(&fixture.path, 2).expect("reopen corrupt store");
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn logical_integrity_rejects_duplicate_search_projection_rows() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let message = owner_message(
        &mut store,
        &fixture,
        "Remember the duplicate projection canary.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &message);
    store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&message),
                MemoryId::new(),
                "Duplicate projection rows must fail closed.",
                120,
            ),
            EventId::new(),
        )
        .expect("memory");
    store
        .logical_integrity_report(&evidence)
        .expect("baseline integrity");
    drop(store);

    let raw = Connection::open(&fixture.path).expect("raw corruption connection");
    assert_eq!(
        raw.execute(
            "INSERT INTO memory_fts(stable_id, version, scope_partition, content)
             SELECT stable_id, version, scope_partition, content FROM memory_fts LIMIT 1",
            [],
        )
        .expect("duplicate search projection"),
        1
    );
    drop(raw);

    let reopened = MemoryStore::open(&fixture.path, 2).expect("reopen corrupt store");
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn indexed_search_row_identity_is_btree_backed_and_fails_closed_when_missing() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let message = owner_message(
        &mut store,
        &fixture,
        "Remember the indexed projection canary.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &message);
    let memory = store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&message),
                MemoryId::new(),
                "Indexed projection deletion must fail closed.",
                120,
            ),
            EventId::new(),
        )
        .expect("memory");
    drop(store);

    let raw = Connection::open(&fixture.path).expect("raw inspection connection");
    let mut statement = raw
        .prepare(
            "EXPLAIN QUERY PLAN
             SELECT fts_rowid FROM memory_fts_rows WHERE stable_id = ?1",
        )
        .expect("prepare query plan");
    let details = statement
        .query_map([memory.memory_id.to_string()], |row| {
            row.get::<_, String>(3)
        })
        .expect("query plan")
        .collect::<Result<Vec<_>, _>>()
        .expect("query plan rows");
    assert!(details.iter().any(|detail| detail.contains("SEARCH")));
    assert!(details.iter().all(|detail| !detail.starts_with("SCAN ")));
    drop(statement);
    assert_eq!(
        raw.execute(
            "DELETE FROM memory_fts_rows WHERE stable_id = ?1",
            [memory.memory_id.to_string()],
        )
        .expect("remove row identity"),
        1
    );
    drop(raw);

    let mut reopened = MemoryStore::open(&fixture.path, 2).expect("reopen corrupt store");
    let deleted = MemoryState {
        admission: MemoryAdmission::Candidate,
        verification: MemoryVerification::OwnerApproved,
        lifecycle: MemoryLifecycle::Deleted,
    };
    assert!(matches!(
        reopened.transition_memory(&MemoryTransition {
            memory_id: memory.memory_id,
            expected_version: memory.version,
            expected_integrity_sha256: memory.integrity_sha256,
            expected_state: MemoryState::OWNER_APPROVED,
            new_state: deleted,
            authorizing_owner_id: fixture.owner,
            event_id: EventId::new(),
            occurred_at_ms: 130,
        }),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert_eq!(
        reopened
            .current_memory(memory.memory_id)
            .expect("rolled-back head")
            .state,
        MemoryState::OWNER_APPROVED
    );
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    reopened
        .rebuild_search_projections(EventId::new(), 140)
        .expect("repair derived search projection");
    reopened
        .logical_integrity_report(&evidence)
        .expect("repaired integrity");
}

#[test]
fn version_five_search_projection_migration_rejects_missing_legacy_rows_atomically() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let message = owner_message(
        &mut store,
        &fixture,
        "Remember the migration integrity canary.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &message);
    let memory = store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&message),
                MemoryId::new(),
                "Migration must not bless a missing legacy projection.",
                120,
            ),
            EventId::new(),
        )
        .expect("memory");
    drop(store);

    let raw = Connection::open(&fixture.path).expect("legacy fixture connection");
    downgrade_search_projection_to_version_six(&raw);
    raw.execute_batch(
        "DROP TABLE knowledge_fts_rows;
         DROP TABLE memory_fts_rows;
         DELETE FROM schema_migrations WHERE version = 6;
         PRAGMA user_version = 5;",
    )
    .expect("reduce fixture to version five");
    assert_eq!(
        raw.execute(
            "DELETE FROM memory_fts WHERE stable_id = ?1",
            [memory.memory_id.to_string()],
        )
        .expect("remove legacy projection"),
        1
    );
    drop(raw);

    assert!(matches!(
        MemoryStore::open(&fixture.path, 2),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let inspected = Connection::open(&fixture.path).expect("inspect rolled-back migration");
    let version: i64 = inspected
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("schema version");
    let mapping_tables: i64 = inspected
        .query_row(
            "SELECT count(*) FROM sqlite_schema
             WHERE type = 'table' AND name IN ('memory_fts_rows', 'knowledge_fts_rows')",
            [],
            |row| row.get(0),
        )
        .expect("mapping table count");
    assert_eq!(version, 5);
    assert_eq!(mapping_tables, 0);
}

fn downgrade_search_projection_to_version_six(connection: &Connection) {
    connection
        .execute_batch(
            "BEGIN IMMEDIATE;
             DROP TABLE stage_issue_heads;
             DROP TABLE stage_issue_events;
             DROP TABLE stage_issues;
             DROP TABLE delivery_profile_heads;
             DROP TABLE delivery_profile_events;
             DROP TABLE resource_pressure_head;
             DROP TABLE resource_pressure_events;
             DROP TABLE resource_pressure_observations;
             DROP TABLE turn_attachments;
             DROP TABLE causal_replans;
             DROP TABLE completion_verifications;
             DROP TABLE completion_audit_results;
             DROP TABLE completion_audit_generation_turns;
             DROP TABLE repair_problem_heads;
             DROP TABLE repair_problem_events;
             DROP TABLE repair_attempts;
             DROP TABLE completion_audit_requests;
             DROP TABLE completion_candidates;
             DROP TABLE repair_problems;
             DROP TABLE nested_model_turn_bindings;
             DROP TABLE action_attempt_heads;
             DROP TABLE action_attempt_events;
             DROP TABLE action_attempts;
             DROP TABLE notification_delivery_heads;
             DROP TABLE notification_ack_events;
             DROP TABLE notification_events;
             DROP TABLE model_permit_head;
             DROP TABLE model_turn_heads;
             DROP TABLE model_turn_terminal_results;
             DROP TABLE model_turn_dispatch_bindings;
             DROP TABLE model_turn_events;
             DROP TABLE model_turn_bindings;
             DROP TABLE model_turn_requests;
             DROP TABLE worker_checkpoint_heads;
             DROP TABLE worker_checkpoints;
             DROP TABLE worker_lease_heads;
             DROP TABLE worker_lease_events;
             DROP TABLE worker_registrations;
             DROP TABLE plan_node_heads;
             DROP TABLE plan_node_events;
             DROP TABLE plan_revision_events;
             DROP TABLE active_goal_heads;
             DROP TABLE plan_heads;
             DROP TABLE plan_node_dependencies;
             DROP TABLE plan_nodes;
             DROP TABLE plan_revisions;
             DROP TABLE durable_goals;
             CREATE TABLE memory_fts_v6_rows(
                 rowid INTEGER PRIMARY KEY,
                 stable_id TEXT NOT NULL,
                 version TEXT NOT NULL,
                 content TEXT NOT NULL
             );
             INSERT INTO memory_fts_v6_rows(rowid, stable_id, version, content)
             SELECT rowid, stable_id, version, content FROM memory_fts;
             CREATE TABLE knowledge_fts_v6_rows(
                 rowid INTEGER PRIMARY KEY,
                 stable_id TEXT NOT NULL,
                 version TEXT NOT NULL,
                 content TEXT NOT NULL
             );
             INSERT INTO knowledge_fts_v6_rows(rowid, stable_id, version, content)
             SELECT rowid, stable_id, version, content FROM knowledge_fts;
             DROP TABLE memory_fts;
             DROP TABLE knowledge_fts;
             CREATE VIRTUAL TABLE memory_fts USING fts5(
                 stable_id UNINDEXED, version UNINDEXED, content,
                 tokenize='unicode61 remove_diacritics 2'
             );
             CREATE VIRTUAL TABLE knowledge_fts USING fts5(
                 stable_id UNINDEXED, version UNINDEXED, content,
                 tokenize='unicode61 remove_diacritics 2'
             );
             INSERT INTO memory_fts(rowid, stable_id, version, content)
             SELECT rowid, stable_id, version, content FROM memory_fts_v6_rows;
             INSERT INTO knowledge_fts(rowid, stable_id, version, content)
             SELECT rowid, stable_id, version, content FROM knowledge_fts_v6_rows;
             DROP TABLE memory_fts_v6_rows;
             DROP TABLE knowledge_fts_v6_rows;
             DELETE FROM schema_migrations WHERE version >= 7;
             PRAGMA user_version = 6;
             COMMIT;",
        )
        .expect("reduce search projection to version six");
}

#[test]
fn version_six_search_projection_migrates_to_scope_partitions_without_recall_loss() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store, false, true);
    let message = owner_message(
        &mut store,
        &fixture,
        "Remember the scope partition migration canary.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &message);
    let memory = store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&message),
                MemoryId::new(),
                "scopepartitionmigrationbeacon remains recallable",
                120,
            ),
            EventId::new(),
        )
        .expect("memory");
    assert_retrieval_count(
        &store,
        project_scope(&fixture),
        "scopepartitionmigrationbeacon",
        1,
    );
    drop(store);

    let raw = Connection::open(&fixture.path).expect("version six fixture connection");
    downgrade_search_projection_to_version_six(&raw);
    drop(raw);

    let migrated = MemoryStore::open(&fixture.path, 2).expect("migrated store");
    assert_eq!(
        migrated
            .retrieve(&query(
                project_scope(&fixture),
                "scopepartitionmigrationbeacon",
            ))
            .expect("retrieval after migration")[0]
            .stable_id,
        memory.memory_id.to_string()
    );
    migrated
        .logical_integrity_report(&evidence)
        .expect("migrated logical integrity");
    drop(migrated);

    let inspected = Connection::open(&fixture.path).expect("inspect migrated schema");
    let version: i64 = inspected
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("schema version");
    let migration_rows: i64 = inspected
        .query_row(
            "SELECT count(*) FROM schema_migrations WHERE version = 7",
            [],
            |row| row.get(0),
        )
        .expect("migration row");
    let partition_columns: i64 = inspected
        .query_row(
            "SELECT count(*) FROM pragma_table_info('memory_fts')
             WHERE name = 'scope_partition'",
            [],
            |row| row.get(0),
        )
        .expect("scope partition column");
    assert_eq!(version, 28);
    assert_eq!(migration_rows, 1);
    assert_eq!(partition_columns, 1);
}

#[test]
fn version_six_search_projection_migration_rejects_corruption_atomically() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    fixture.create(&mut store, false, true);
    let message = owner_message(
        &mut store,
        &fixture,
        "Remember the version six corruption canary.",
        110,
        None,
    );
    authorize_memory_source(&mut store, &fixture, &message);
    let memory = store
        .remember_owner(
            &owner_memory(
                &fixture,
                owner_source(&message),
                MemoryId::new(),
                "version six corruption must fail closed",
                120,
            ),
            EventId::new(),
        )
        .expect("memory");
    drop(store);

    let raw = Connection::open(&fixture.path).expect("version six fixture connection");
    downgrade_search_projection_to_version_six(&raw);
    assert_eq!(
        raw.execute(
            "DELETE FROM memory_fts WHERE stable_id = ?1",
            [memory.memory_id.to_string()],
        )
        .expect("corrupt legacy projection"),
        1
    );
    drop(raw);

    assert!(matches!(
        MemoryStore::open(&fixture.path, 2),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let inspected = Connection::open(&fixture.path).expect("inspect rolled-back migration");
    let version: i64 = inspected
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("schema version");
    let partition_columns: i64 = inspected
        .query_row(
            "SELECT count(*) FROM pragma_table_info('memory_fts')
             WHERE name = 'scope_partition'",
            [],
            |row| row.get(0),
        )
        .expect("scope partition column");
    assert_eq!(version, 6);
    assert_eq!(partition_columns, 0);
}

#[test]
fn version_six_search_projection_migration_rejects_declared_schema_drift() {
    let fixture = Fixture::new();
    let store = MemoryStore::open(&fixture.path, 1).expect("store");
    drop(store);

    let raw = Connection::open(&fixture.path).expect("drifted version six fixture");
    raw.execute_batch(
        "DELETE FROM schema_migrations WHERE version >= 7;
         PRAGMA user_version = 6;",
    )
    .expect("mislabel version seven projection as version six");
    drop(raw);

    assert!(matches!(
        MemoryStore::open(&fixture.path, 2),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let inspected = Connection::open(&fixture.path).expect("inspect rejected schema drift");
    let version: i64 = inspected
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("schema version");
    let partition_columns: i64 = inspected
        .query_row(
            "SELECT count(*) FROM pragma_table_info('memory_fts')
             WHERE name = 'scope_partition'",
            [],
            |row| row.get(0),
        )
        .expect("scope partition column");
    assert_eq!(version, 6);
    assert_eq!(partition_columns, 1);
}

#[test]
fn logical_integrity_rejects_projection_and_event_chain_corruption() {
    for corruption in [
        "DROP TRIGGER branches_no_update;
         UPDATE branches SET created_at_ms = created_at_ms + 1;",
        "DROP TRIGGER inbox_no_update;
         UPDATE inbox SET enqueued_at_ms = enqueued_at_ms + 1;",
        "DROP TRIGGER memory_versions_no_update;
         UPDATE memory_versions SET content = 'forged projection';",
        "UPDATE memory_heads SET admission = 'candidate', verification = 'disputed';",
        "DROP TRIGGER memory_events_no_update;
         UPDATE memory_events
         SET payload_json = json_set(payload_json, '$.state.verification', 'disputed');",
    ] {
        assert_logical_corruption_detected(corruption);
    }
}

#[test]
fn capsule_restart_cas_and_corruption_fail_closed() {
    let fixture = Fixture::new();
    let task_id = TaskId::new();
    let mut store = MemoryStore::open(&fixture.path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    let evidence_receipt = evidence
        .put_bytes(b"capsule evidence")
        .expect("capsule evidence");
    fixture.create(&mut store, false, true);
    let first_id = CapsuleId::new();
    let first = CapsuleDraft {
        capsule_id: first_id,
        scope: fixture.scope(),
        conversation_id: fixture.conversation,
        task_state: initial_task_state(task_id, evidence_receipt.sha256, evidence_receipt.bytes),
        expected_previous_capsule: None,
        expected_previous_workspace_revision: None,
        created_at_ms: 200,
    };
    store
        .save_capsule(&first, &evidence)
        .expect("first capsule");
    drop(store);

    let mut reopened = MemoryStore::open(&fixture.path, 2).expect("reopen");
    let loaded = reopened
        .load_capsule(task_id, &fixture.scope(), "commit-one", &evidence)
        .expect("restart load");
    assert_eq!(loaded.capsule_id, first_id);
    assert!(matches!(
        reopened.load_capsule(task_id, &fixture.scope(), "stale-commit", &evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut stale = first.clone();
    stale.capsule_id = CapsuleId::new();
    stale.task_state.workspace_revision = "commit-two".into();
    stale.task_state.important_files[0].workspace_revision = "commit-two".into();
    stale.expected_previous_capsule = Some(CapsuleId::new());
    stale.expected_previous_workspace_revision = Some("commit-one".into());
    stale.created_at_ms = 210;
    assert!(matches!(
        reopened.save_capsule(&stale, &evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut changed_goal = stale.clone();
    changed_goal.expected_previous_capsule = Some(first_id);
    changed_goal.task_state.immutable_goal = "Silently replace the owner goal.".into();
    assert!(matches!(
        reopened.save_capsule(&changed_goal, &evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let mut changed_scope = stale.clone();
    changed_scope.expected_previous_capsule = Some(first_id);
    changed_scope.scope.owner_id = OwnerId::new();
    assert!(matches!(
        reopened.save_capsule(&changed_scope, &evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let mut second = stale;
    second.expected_previous_capsule = Some(first_id);
    let second = reopened
        .save_capsule(&second, &evidence)
        .expect("second capsule");
    assert_eq!(second.version, 2);
    drop(reopened);

    let raw = Connection::open(&fixture.path).expect("raw corruption connection");
    raw.execute_batch("DROP TRIGGER capsules_no_update;")
        .expect("drop immutable trigger for corruption injection");
    raw.execute(
        "UPDATE capsules SET record_json = json_set(record_json, '$.created_at_ms', 999)
         WHERE capsule_id = ?1",
        [second.capsule_id.to_string()],
    )
    .expect("inject corruption");
    drop(raw);
    let reopened = MemoryStore::open(&fixture.path, 3).expect("reopen corrupt store");
    assert!(matches!(
        reopened.load_capsule(task_id, &fixture.scope(), "commit-two", &evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}
