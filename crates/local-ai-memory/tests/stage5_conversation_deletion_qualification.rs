use local_ai_core::{
    BranchId, CapsuleId, CompactionBlockId, CompactionId, ConversationId, DispositionId, EventId,
    GoalId, InboxEntryId, MemoryId, MessageId, OwnerId, PlanId, ProfileId, ProjectId, Sha256Digest,
    TaskId, WorkingContextArtifactId,
};
use local_ai_memory::{
    ActiveTaskState, CapsuleDraft, ClaimApplicability, CompactionBlockDraft, CompactionBlockKind,
    CompactionDraft, CompactionFidelity, ContextScope, ConversationCreate,
    ConversationDeletionRequest, Disposition, DispositionKind, EvidenceReference, MemoryAuthority,
    MemoryDraft, MemoryKind, MemoryLifecycle, MemoryScope, MemoryStore, MemoryStoreError,
    MessageRecord, MessageRole, NewMessage, RecordSource, RetentionPolicy, RevisionBoundFile,
    SourceType, WorkingContextArtifactDraft, WorkingContextArtifactKind,
    WorkingContextSourceDomain, WorkingContextSourceRef,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use std::collections::BTreeMap;
use tempfile::TempDir;

struct Chat {
    conversation_id: ConversationId,
    branch_id: BranchId,
    scope: ContextScope,
    conversation_sha256: Sha256Digest,
}

fn create_chat(
    store: &mut MemoryStore,
    owner_id: OwnerId,
    profile_id: ProfileId,
    project_id: ProjectId,
    created_at_ms: i64,
) -> Chat {
    let conversation_id = ConversationId::new();
    let branch_id = BranchId::new();
    let scope = ContextScope {
        owner_id,
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        conversation_id: Some(conversation_id),
    };
    let record = store
        .create_conversation(&ConversationCreate {
            conversation_id,
            initial_branch_id: branch_id,
            scope: scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms,
        })
        .expect("conversation");
    Chat {
        conversation_id,
        branch_id,
        scope,
        conversation_sha256: Sha256Digest::hash(
            serde_json::to_string(&record)
                .expect("conversation JSON")
                .as_bytes(),
        ),
    }
}

fn authorized_owner_source(
    store: &mut MemoryStore,
    chat: &Chat,
    text: &str,
    occurred_at_ms: i64,
) -> (RecordSource, MessageRecord) {
    let inbox_entry_id = InboxEntryId::new();
    let (message, _, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id: chat.conversation_id,
                branch_id: chat.branch_id,
                role: MessageRole::Owner,
                content: text.into(),
                occurred_at_ms,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            inbox_entry_id,
            "America/Phoenix",
            occurred_at_ms - 10,
        )
        .expect("owner message");
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id,
                kind: DispositionKind::Control,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: occurred_at_ms + 1,
                rationale: "owner explicitly authorized the memory source".into(),
            },
            &chat.scope,
        )
        .expect("source disposition");
    (
        RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: message.message_id.to_string(),
            source_sha256: message.integrity_sha256,
            provenance: "exact retained owner message".into(),
        },
        message,
    )
}

fn memory_draft(
    memory_id: MemoryId,
    scope_kind: MemoryScope,
    scope: ContextScope,
    sources: Vec<RecordSource>,
    content: &str,
    created_at_ms: i64,
) -> MemoryDraft {
    MemoryDraft {
        memory_id,
        expected_prior: None,
        scope_kind,
        scope,
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Constraint,
        content: content.into(),
        sources,
        provenance: "owner-authorized deletion qualification fixture".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms,
        observed_at_ms: created_at_ms - 10,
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

#[test]
#[allow(clippy::too_many_lines)] // Keep the atomic purge and independent-source survival gate together.
fn conversation_purge_removes_private_planes_and_preserves_independent_project_support() {
    let root = TempDir::new().expect("temporary root");
    let database = root.path().join("memory.sqlite3");
    let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
    let owner_id = OwnerId::new();
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let mut store = MemoryStore::open(&database, 100).expect("memory store");
    let deleted_chat = create_chat(&mut store, owner_id, profile_id, project_id, 100);
    let retained_chat = create_chat(&mut store, owner_id, profile_id, project_id, 200);
    let (deleted_source, _) = authorized_owner_source(
        &mut store,
        &deleted_chat,
        "DELETE-ME-PRIVATE-CHAT-STRING and retain the receipt rule.",
        300,
    );
    let (retained_source, _) = authorized_owner_source(
        &mut store,
        &retained_chat,
        "Independently confirm the project receipt rule.",
        400,
    );

    let project_memory_id = MemoryId::new();
    let project_scope = ContextScope {
        owner_id,
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        conversation_id: None,
    };
    store
        .remember_owner(
            &memory_draft(
                project_memory_id,
                MemoryScope::Project,
                project_scope.clone(),
                vec![deleted_source.clone(), retained_source.clone()],
                "Project promotion requires a hash-bound receipt.",
                500,
            ),
            EventId::new(),
        )
        .expect("independently supported project memory");
    let chat_memory_id = MemoryId::new();
    store
        .remember_owner(
            &memory_draft(
                chat_memory_id,
                MemoryScope::Conversation,
                deleted_chat.scope.clone(),
                vec![deleted_source],
                "This value belongs only to the deleted chat.",
                510,
            ),
            EventId::new(),
        )
        .expect("chat memory");

    let operation_id = EventId::new();
    let request = ConversationDeletionRequest {
        operation_id,
        authorizing_owner_id: owner_id,
        conversation_id: deleted_chat.conversation_id,
        expected_conversation_sha256: deleted_chat.conversation_sha256,
        occurred_at_ms: 600,
    };
    let receipt = store
        .delete_conversation(&request)
        .expect("conversation purge");
    assert_eq!(receipt.counts.messages, 1);
    assert_eq!(receipt.counts.branches, 1);
    assert_eq!(receipt.counts.inbox_entries, 1);
    assert_eq!(receipt.counts.dispositions, 1);
    assert_eq!(receipt.counts.time_contexts, 1);
    assert_eq!(receipt.counts.source_memory_rewritten, 1);
    assert_eq!(receipt.counts.source_memory_deleted, 1);
    assert!(receipt.database_secure_delete);
    assert!(receipt.fts_secure_delete);
    assert!(receipt.vacuum_recommended);
    assert_eq!(
        receipt,
        store.delete_conversation(&request).expect("exact retry")
    );

    let project_memory = store
        .current_memory(project_memory_id)
        .expect("surviving project memory");
    assert_eq!(project_memory.version, 2);
    assert_eq!(project_memory.sources, vec![retained_source]);
    assert!(
        store
            .retrieve_memory_exact(
                project_memory_id,
                &project_scope,
                &ClaimApplicability::default(),
                700,
            )
            .expect("project retrieval")
            .is_some()
    );
    assert_eq!(
        store
            .current_memory(chat_memory_id)
            .expect("deleted audit memory")
            .state
            .lifecycle,
        MemoryLifecycle::Deleted
    );
    assert!(matches!(
        store.message_page(
            deleted_chat.conversation_id,
            deleted_chat.branch_id,
            None,
            10
        ),
        Err(MemoryStoreError::NotFound)
    ));
    assert_eq!(
        store
            .message_page(
                retained_chat.conversation_id,
                retained_chat.branch_id,
                None,
                10
            )
            .expect("retained chat")
            .messages
            .len(),
        1
    );

    let report = store
        .logical_integrity_report(&evidence)
        .expect("post-purge logical integrity");
    assert_eq!(report.conversations, 1);
    assert_eq!(report.messages, 1);
    assert_eq!(report.conversation_deletion_tombstones, 1);
    let connection = Connection::open(&database).expect("read database");
    let deleted_text_rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE content LIKE '%DELETE-ME-PRIVATE-CHAT-STRING%'",
            [],
            |row| row.get(0),
        )
        .expect("deleted text query");
    assert_eq!(deleted_text_rows, 0);
    drop(connection);
    drop(store);

    let reopened = MemoryStore::open(&database, 800).expect("restart");
    reopened
        .logical_integrity_report(&evidence)
        .expect("restart logical integrity");
    assert!(matches!(
        reopened.message_page(
            deleted_chat.conversation_id,
            deleted_chat.branch_id,
            None,
            10
        ),
        Err(MemoryStoreError::NotFound)
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // Keep all three purged continuity planes in one gate.
fn conversation_purge_removes_capsule_compaction_and_context_manifests() {
    let root = TempDir::new().expect("temporary root");
    let database = root.path().join("memory.sqlite3");
    let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
    let owner_id = OwnerId::new();
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let mut store = MemoryStore::open(&database, 100).expect("memory store");
    let chat = create_chat(&mut store, owner_id, profile_id, project_id, 100);
    let (_, message) = authorized_owner_source(
        &mut store,
        &chat,
        "Retain the exact goal until this conversation is deleted.",
        200,
    );

    let compaction = store
        .publish_compaction(
            &CompactionDraft {
                compaction_id: CompactionId::new(),
                expected_previous: None,
                scope: chat.scope.clone(),
                conversation_id: chat.conversation_id,
                branch_id: chat.branch_id,
                through_seq: message.seq,
                blocks: vec![CompactionBlockDraft {
                    block_id: CompactionBlockId::new(),
                    kind: CompactionBlockKind::Goal,
                    fidelity: CompactionFidelity::Exact,
                    content: message.content.clone(),
                    source_message_ids: vec![message.message_id],
                }],
                created_at_ms: 300,
            },
            EventId::new(),
        )
        .expect("compaction");

    let task_id = TaskId::new();
    let workspace_revision = "deletion-qualification-revision".to_owned();
    let verifier = evidence
        .put_bytes(b"independent continuation evidence")
        .expect("capsule evidence");
    let capsule = store
        .save_capsule(
            &CapsuleDraft {
                capsule_id: CapsuleId::new(),
                scope: chat.scope.clone(),
                conversation_id: chat.conversation_id,
                task_state: ActiveTaskState {
                    task_id,
                    goal_id: GoalId::new(),
                    immutable_goal: "Resume only from controller-owned evidence.".into(),
                    active_plan_id: PlanId::new(),
                    plan_revision: 1,
                    accepted_steps: vec!["capture exact state".into()],
                    pending_steps: vec!["independent verification".into()],
                    workspace_revision: workspace_revision.clone(),
                    important_files: vec![RevisionBoundFile {
                        relative_path: "src/lib.rs".into(),
                        workspace_revision: workspace_revision.clone(),
                        sha256: Sha256Digest::hash(b"revision-bound-file"),
                    }],
                    evidence: vec![EvidenceReference {
                        evidence_id: "continuation-verifier".into(),
                        sha256: verifier.sha256,
                        bytes: verifier.bytes,
                    }],
                    failed_checks: vec!["verification remains pending".into()],
                    unresolved_actions: vec!["run verifier".into()],
                    open_drafts: Vec::new(),
                    background_processes: Vec::new(),
                    remaining_budgets: BTreeMap::from([("turns".into(), 10)]),
                },
                expected_previous_capsule: None,
                expected_previous_workspace_revision: None,
                created_at_ms: 310,
            },
            &evidence,
        )
        .expect("capsule");

    let applicability = ClaimApplicability {
        task_id: Some(task_id),
        branch_id: Some(chat.branch_id),
        workspace_revision: Some(workspace_revision.clone()),
    };
    let artifact = store
        .publish_working_context_artifact(
            &WorkingContextArtifactDraft {
                artifact_id: WorkingContextArtifactId::new(),
                scope: chat.scope.clone(),
                applicability: applicability.clone(),
                kind: WorkingContextArtifactKind::ConversationArchive,
                content: "Private compressed context that must leave the database.".into(),
                sources: vec![
                    WorkingContextSourceRef {
                        domain: WorkingContextSourceDomain::Compaction,
                        source_id: compaction.compaction_id.to_string(),
                        version: Some(compaction.version),
                        integrity_sha256: compaction.integrity_sha256,
                    },
                    WorkingContextSourceRef {
                        domain: WorkingContextSourceDomain::Capsule,
                        source_id: capsule.capsule_id.to_string(),
                        version: Some(capsule.version),
                        integrity_sha256: capsule.integrity_sha256,
                    },
                ],
                created_at_ms: 320,
                expires_at_ms: None,
            },
            EventId::new(),
            &evidence,
        )
        .expect("working-context artifact");

    let receipt = store
        .delete_conversation(&ConversationDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: owner_id,
            conversation_id: chat.conversation_id,
            expected_conversation_sha256: chat.conversation_sha256,
            occurred_at_ms: 400,
        })
        .expect("conversation purge");
    assert_eq!(receipt.counts.capsules, 1);
    assert_eq!(receipt.counts.compactions, 1);
    assert_eq!(receipt.counts.working_context_artifacts, 1);
    assert_eq!(
        receipt.evidence_gc_candidates,
        vec![artifact.compressed_sha256]
    );
    assert!(
        evidence.object_path(artifact.compressed_sha256).is_file(),
        "shared content-addressed objects require a separate reference audit"
    );
    assert!(matches!(
        store.load_capsule(task_id, &chat.scope, &workspace_revision, &evidence),
        Err(MemoryStoreError::NotFound)
    ));
    assert!(matches!(
        store.current_compaction(&chat.scope, chat.conversation_id, chat.branch_id),
        Err(MemoryStoreError::NotFound)
    ));
    assert!(matches!(
        store.read_working_context_artifact(
            artifact.artifact_id,
            &chat.scope,
            &applicability,
            500,
            &evidence,
        ),
        Err(MemoryStoreError::NotFound)
    ));
    let report = store
        .logical_integrity_report(&evidence)
        .expect("post-purge integrity");
    assert_eq!(report.capsules, 0);
    assert_eq!(report.compaction_revisions, 0);
    assert_eq!(report.working_context_artifacts, 0);
    assert_eq!(report.conversation_deletion_tombstones, 1);
}

#[test]
fn conversation_purge_is_owner_digest_replay_and_tamper_bound() {
    let root = TempDir::new().expect("temporary root");
    let database = root.path().join("memory.sqlite3");
    let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
    let owner_id = OwnerId::new();
    let mut store = MemoryStore::open(&database, 100).expect("memory store");
    let chat = create_chat(
        &mut store,
        owner_id,
        ProfileId::new(),
        ProjectId::new(),
        100,
    );

    let operation_id = EventId::new();
    let valid = ConversationDeletionRequest {
        operation_id,
        authorizing_owner_id: owner_id,
        conversation_id: chat.conversation_id,
        expected_conversation_sha256: chat.conversation_sha256,
        occurred_at_ms: 200,
    };
    assert!(matches!(
        store.delete_conversation(&ConversationDeletionRequest {
            authorizing_owner_id: OwnerId::new(),
            ..valid.clone()
        }),
        Err(MemoryStoreError::NotFound)
    ));
    assert!(matches!(
        store.delete_conversation(&ConversationDeletionRequest {
            expected_conversation_sha256: Sha256Digest::hash(b"stale conversation revision"),
            ..valid.clone()
        }),
        Err(MemoryStoreError::StaleRevision)
    ));

    let receipt = store.delete_conversation(&valid).expect("valid purge");
    assert_eq!(
        store.delete_conversation(&valid).expect("exact replay"),
        receipt
    );
    assert!(matches!(
        store.delete_conversation(&ConversationDeletionRequest {
            occurred_at_ms: 201,
            ..valid.clone()
        }),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert!(matches!(
        store.delete_conversation(&ConversationDeletionRequest {
            operation_id: EventId::new(),
            ..valid
        }),
        Err(MemoryStoreError::ConversationAlreadyDeleted { operation_id: prior })
            if prior == operation_id.to_string()
    ));
    store
        .logical_integrity_report(&evidence)
        .expect("pre-tamper integrity");
    drop(store);

    let raw = Connection::open(&database).expect("raw corruption connection");
    raw.execute_batch(
        "DROP TRIGGER conversation_deletion_tombstones_no_update;
         UPDATE conversation_deletion_tombstones
         SET integrity_sha256 = zeroblob(32);",
    )
    .expect("deliberate receipt corruption");
    drop(raw);
    let reopened = MemoryStore::open(&database, 300).expect("reopen corrupt store");
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}
