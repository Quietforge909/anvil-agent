use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, InboxEntryId, MemoryId, MessageId, OwnerId,
    ProfileId, ProjectId, Sha256Digest,
};
use local_ai_memory::{
    ClaimApplicability, ContextScope, ConversationCreate, Disposition, DispositionKind,
    MemoryAuthority, MemoryDraft, MemoryKind, MemoryScope, MemoryStorageQuotaUpdate, MemoryStore,
    MemoryStoreError, MessageRole, NewMessage, RecordSource, RetentionPolicy, SourceType,
};
use local_ai_store::EvidenceStore;
use tempfile::TempDir;

const GIB: u64 = 1024 * 1024 * 1024;

#[test]
#[allow(clippy::too_many_lines)] // Keep one end-to-end quota lifecycle in one receipt-shaped test.
fn owner_quota_is_versioned_restart_safe_and_counts_memory_but_not_raw_chat() {
    let root = TempDir::new().expect("temporary root");
    let database = root.path().join("memory.sqlite3");
    let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
    let owner_id = OwnerId::new();
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let conversation_id = ConversationId::new();
    let branch_id = BranchId::new();
    let conversation_scope = ContextScope {
        owner_id,
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        conversation_id: Some(conversation_id),
    };
    let project_scope = ContextScope {
        conversation_id: None,
        ..conversation_scope.clone()
    };

    let mut store = MemoryStore::open(&database, 100).expect("memory store");
    store
        .create_conversation(&ConversationCreate {
            conversation_id,
            initial_branch_id: branch_id,
            scope: conversation_scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms: 100,
        })
        .expect("conversation");

    let initial_quota = store.storage_quota(owner_id).expect("default quota");
    assert_eq!(initial_quota.version, 1);
    assert_eq!(initial_quota.limit_bytes, 20 * GIB);
    let before_chat = store.storage_usage(owner_id, 105).expect("initial usage");

    let inbox_entry_id = InboxEntryId::new();
    let (message, _, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: "Please remember that project receipts must remain hash-bound.".into(),
                occurred_at_ms: 110,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            inbox_entry_id,
            "America/Phoenix",
            100,
        )
        .expect("owner message");
    let after_raw_chat = store.storage_usage(owner_id, 111).expect("raw-chat usage");
    assert_eq!(
        after_raw_chat.total_counted_bytes,
        before_chat.total_counted_bytes
    );

    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id,
                kind: DispositionKind::Control,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: 120,
                rationale: "owner explicitly authorized this memory source".into(),
            },
            &conversation_scope,
        )
        .expect("source authorization");
    let before_memory = store
        .storage_usage(owner_id, 125)
        .expect("pre-memory usage");
    let memory = store
        .remember_owner(
            &MemoryDraft {
                memory_id: MemoryId::new(),
                expected_prior: None,
                scope_kind: MemoryScope::Project,
                scope: project_scope,
                applicability: ClaimApplicability::default(),
                kind: MemoryKind::Constraint,
                content: "Project receipts must remain hash-bound.".into(),
                sources: vec![RecordSource {
                    source_type: SourceType::OwnerMessage,
                    source_id: message.message_id.to_string(),
                    source_sha256: message.integrity_sha256,
                    provenance: "exact retained owner message".into(),
                }],
                provenance: "owner-authorized project constraint".into(),
                derivation: None,
                authority: MemoryAuthority::OwnerExplicit,
                created_at_ms: 130,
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
    assert_ne!(memory.integrity_sha256, Sha256Digest::from_bytes([0; 32]));
    let after_memory = store
        .storage_usage(owner_id, 131)
        .expect("post-memory usage");
    assert!(after_memory.memory_bytes > before_memory.memory_bytes);
    assert!(after_memory.total_counted_bytes > before_memory.total_counted_bytes);

    let reduced = store
        .update_storage_quota(&MemoryStorageQuotaUpdate {
            owner_id,
            expected_version: initial_quota.version,
            expected_integrity_sha256: initial_quota.integrity_sha256,
            limit_bytes: GIB,
            event_id: EventId::new(),
            occurred_at_ms: 140,
        })
        .expect("reduce within current usage");
    assert_eq!(reduced.version, 2);
    assert_eq!(reduced.limit_bytes, GIB);
    assert!(matches!(
        store.update_storage_quota(&MemoryStorageQuotaUpdate {
            owner_id,
            expected_version: initial_quota.version,
            expected_integrity_sha256: initial_quota.integrity_sha256,
            limit_bytes: GIB,
            event_id: EventId::new(),
            occurred_at_ms: 150,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert!(matches!(
        store.update_storage_quota(&MemoryStorageQuotaUpdate {
            owner_id,
            expected_version: reduced.version,
            expected_integrity_sha256: reduced.integrity_sha256,
            limit_bytes: GIB - 1,
            event_id: EventId::new(),
            occurred_at_ms: 150,
        }),
        Err(MemoryStoreError::InvalidInput("storage quota limit"))
    ));

    let report = store
        .logical_integrity_report(&evidence)
        .expect("logical quota audit");
    assert_eq!(report.memory_storage_quotas, 1);
    assert_eq!(report.memory_storage_quota_events, 2);
    let database_integrity = store.integrity_report().expect("database integrity");
    assert!(database_integrity.secure_delete);
    assert!(database_integrity.memory_fts_secure_delete);
    assert!(database_integrity.knowledge_fts_secure_delete);
    let retained_usage = store.storage_usage(owner_id, 160).expect("retained usage");
    drop(store);

    let reopened = MemoryStore::open(&database, 200).expect("restart");
    assert_eq!(
        reopened.storage_quota(owner_id).expect("reopened quota"),
        reduced
    );
    assert_eq!(
        reopened
            .storage_usage(owner_id, 160)
            .expect("reopened usage"),
        retained_usage
    );
    reopened
        .logical_integrity_report(&evidence)
        .expect("reopened logical audit");
}
