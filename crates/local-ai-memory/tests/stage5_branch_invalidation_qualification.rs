use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, InboxEntryId, MemoryId, MessageId, OwnerId,
    ProfileId, ProjectId,
};
use local_ai_memory::{
    ClaimApplicability, ContextScope, ConversationCreate, Disposition, DispositionKind,
    MemoryAuthority, MemoryDraft, MemoryKind, MemoryLifecycle, MemoryScope, MemoryStore,
    MemoryStoreError, MessageRecord, MessageRole, NewMessage, RecordSource, RetentionPolicy,
    SourceType,
};
use local_ai_store::EvidenceStore;
use tempfile::TempDir;

struct Fixture {
    _root: TempDir,
    database: std::path::PathBuf,
    evidence: EvidenceStore,
    scope: ContextScope,
    branch: BranchId,
}

impl Fixture {
    fn new() -> (Self, MemoryStore) {
        let root = TempDir::new().expect("temporary root");
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let conversation_id = ConversationId::new();
        let branch = BranchId::new();
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(conversation_id),
        };
        let mut store = MemoryStore::open(&database, 1).expect("memory store");
        store
            .create_conversation(&ConversationCreate {
                conversation_id,
                initial_branch_id: branch,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 1,
            })
            .expect("conversation");
        (
            Self {
                _root: root,
                database,
                evidence,
                scope,
                branch,
            },
            store,
        )
    }

    fn project_scope(&self) -> ContextScope {
        ContextScope {
            conversation_id: None,
            ..self.scope.clone()
        }
    }
}

fn owner_message(
    store: &mut MemoryStore,
    fixture: &Fixture,
    branch_id: BranchId,
    content: &str,
    occurred_at_ms: i64,
    parent_message_id: Option<MessageId>,
    edit_of_message_id: Option<MessageId>,
) -> MessageRecord {
    let (message, inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id: fixture.scope.conversation_id.expect("conversation"),
                branch_id,
                role: MessageRole::Owner,
                content: content.into(),
                occurred_at_ms,
                parent_message_id,
                retry_of_message_id: None,
                edit_of_message_id,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            1,
        )
        .expect("owner message");
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::Control,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: occurred_at_ms + 1,
                rationale: "owner-authorized memory source".into(),
            },
            &ContextScope {
                conversation_id: Some(message.conversation_id),
                ..fixture.scope.clone()
            },
        )
        .expect("owner disposition");
    message
}

fn remember_message(
    store: &mut MemoryStore,
    fixture: &Fixture,
    source: &MessageRecord,
    content: &str,
    created_at_ms: i64,
) -> MemoryId {
    let memory_id = MemoryId::new();
    store
        .remember_owner(
            &MemoryDraft {
                memory_id,
                expected_prior: None,
                scope_kind: MemoryScope::Project,
                scope: fixture.project_scope(),
                applicability: ClaimApplicability::default(),
                kind: MemoryKind::Fact,
                content: content.into(),
                sources: vec![RecordSource {
                    source_type: SourceType::OwnerMessage,
                    source_id: source.message_id.to_string(),
                    source_sha256: source.integrity_sha256,
                    provenance: "exact owner branch source".into(),
                }],
                provenance: "branch invalidation qualification".into(),
                derivation: None,
                authority: MemoryAuthority::OwnerExplicit,
                created_at_ms,
                observed_at_ms: source.occurred_at_ms,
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

#[test]
#[allow(clippy::too_many_lines)] // One gate keeps prefix, suffix, restart, and audit assertions causal.
fn edited_branch_invalidates_only_the_superseded_suffix_and_survives_restart() {
    let (fixture, mut store) = Fixture::new();
    let first = owner_message(
        &mut store,
        &fixture,
        fixture.branch,
        "stable prefix",
        10,
        None,
        None,
    );
    let second = owner_message(
        &mut store,
        &fixture,
        fixture.branch,
        "superseded value",
        20,
        Some(first.message_id),
        None,
    );
    let third = owner_message(
        &mut store,
        &fixture,
        fixture.branch,
        "dependent old-branch value",
        30,
        Some(second.message_id),
        None,
    );
    let descendant_branch = BranchId::new();
    store
        .fork_branch(
            fixture.scope.conversation_id.expect("conversation"),
            descendant_branch,
            fixture.branch,
            second.message_id,
            35,
        )
        .expect("old descendant branch");
    let descendant_branch_message = owner_message(
        &mut store,
        &fixture,
        descendant_branch,
        "nested dependent old-branch value",
        36,
        Some(second.message_id),
        None,
    );
    let stable_memory = remember_message(&mut store, &fixture, &first, "stable prefix fact", 40);
    let edited_memory = remember_message(&mut store, &fixture, &second, "old edited fact", 41);
    let descendant_memory =
        remember_message(&mut store, &fixture, &third, "old descendant fact", 42);
    let nested_descendant_memory = remember_message(
        &mut store,
        &fixture,
        &descendant_branch_message,
        "nested old descendant fact",
        43,
    );

    let replacement_branch = BranchId::new();
    store
        .fork_branch(
            fixture.scope.conversation_id.expect("conversation"),
            replacement_branch,
            fixture.branch,
            first.message_id,
            50,
        )
        .expect("replacement branch");
    let replacement = owner_message(
        &mut store,
        &fixture,
        replacement_branch,
        "corrected value",
        60,
        Some(first.message_id),
        Some(second.message_id),
    );

    assert_eq!(
        store
            .current_memory(stable_memory)
            .expect("stable memory")
            .state,
        local_ai_memory::MemoryState::OWNER_APPROVED
    );
    assert_eq!(
        store
            .current_memory(edited_memory)
            .expect("edited memory")
            .state
            .lifecycle,
        MemoryLifecycle::Deleted
    );
    assert_eq!(
        store
            .current_memory(descendant_memory)
            .expect("descendant memory")
            .state
            .lifecycle,
        MemoryLifecycle::Deleted
    );
    assert_eq!(
        store
            .current_memory(nested_descendant_memory)
            .expect("nested descendant memory")
            .state
            .lifecycle,
        MemoryLifecycle::Deleted
    );
    assert!(
        store
            .retrieve_memory_exact(
                edited_memory,
                &fixture.project_scope(),
                &ClaimApplicability::default(),
                70,
            )
            .expect("edited retrieval")
            .is_none()
    );
    assert_eq!(
        store
            .message_page(
                fixture.scope.conversation_id.expect("conversation"),
                fixture.branch,
                None,
                10,
            )
            .expect("old branch remains auditable")
            .messages
            .len(),
        3
    );
    assert_eq!(
        store
            .message_page(
                fixture.scope.conversation_id.expect("conversation"),
                replacement_branch,
                None,
                10,
            )
            .expect("replacement branch")
            .messages,
        vec![replacement]
    );
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("branch invalidation integrity");
    assert_eq!(report.source_deletion_tombstones, 3);
    drop(store);

    let reopened = MemoryStore::open(&fixture.database, 80).expect("restart");
    assert_eq!(
        reopened
            .current_memory(edited_memory)
            .expect("restart edited memory")
            .state
            .lifecycle,
        MemoryLifecycle::Deleted
    );
    reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("restart integrity");
}

#[test]
fn edit_or_retry_requires_a_separate_structurally_valid_branch_suffix() {
    let (fixture, mut store) = Fixture::new();
    let first = owner_message(
        &mut store,
        &fixture,
        fixture.branch,
        "first",
        10,
        None,
        None,
    );
    let second = owner_message(
        &mut store,
        &fixture,
        fixture.branch,
        "second",
        20,
        Some(first.message_id),
        None,
    );
    assert!(matches!(
        store.enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id: fixture.scope.conversation_id.expect("conversation"),
                branch_id: fixture.branch,
                role: MessageRole::Owner,
                content: "same-branch rewrite is forbidden".into(),
                occurred_at_ms: 30,
                parent_message_id: Some(first.message_id),
                retry_of_message_id: None,
                edit_of_message_id: Some(second.message_id),
            },
            InboxEntryId::new(),
            "America/Phoenix",
            1,
        ),
        Err(MemoryStoreError::InvalidInput(
            "superseding message lineage"
        ))
    ));
    assert_eq!(
        store
            .message_page(
                fixture.scope.conversation_id.expect("conversation"),
                fixture.branch,
                None,
                10,
            )
            .expect("unchanged branch")
            .messages
            .len(),
        2
    );
}
