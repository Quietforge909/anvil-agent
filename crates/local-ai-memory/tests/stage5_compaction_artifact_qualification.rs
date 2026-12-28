use local_ai_core::{
    BranchId, CompactionBlockId, CompactionId, ConversationId, EventId, InboxEntryId, MessageId,
    OwnerId, ProfileId, ProjectId, WorkingContextArtifactId,
};
use local_ai_memory::{
    ClaimApplicability, CompactionBlockDraft, CompactionBlockKind, CompactionDraft,
    CompactionFidelity, CompactionRevision, ContextScope, ConversationCreate, MemoryStore,
    MemoryStoreError, MessageRecord, MessageRole, NewMessage, WorkingContextArtifactDraft,
    WorkingContextArtifactKind, WorkingContextArtifactStatus, WorkingContextArtifactTransition,
    WorkingContextSourceDomain, WorkingContextSourceRef,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use std::fs;
use tempfile::TempDir;

struct Fixture {
    _root: TempDir,
    database: std::path::PathBuf,
    evidence: EvidenceStore,
    scope: ContextScope,
    root_branch: BranchId,
    retry_branch: BranchId,
    root_owner: MessageRecord,
    discarded_assistant: MessageRecord,
    retry_owner: MessageRecord,
}

#[test]
fn visible_pages_preserve_fork_ancestors_without_discarded_sibling_history() {
    let (fixture, store) = Fixture::new();
    let conversation = fixture.scope.conversation_id.unwrap();
    let first = store
        .visible_message_page(conversation, fixture.retry_branch, None, 1)
        .unwrap();
    assert_eq!(first.messages, vec![fixture.root_owner.clone()]);
    assert_eq!(first.next_after_seq, Some(fixture.root_owner.seq));
    let second = store
        .visible_message_page(conversation, fixture.retry_branch, first.next_after_seq, 1)
        .unwrap();
    assert_eq!(second.messages, vec![fixture.retry_owner.clone()]);
    assert_eq!(second.next_after_seq, None);
    let all = store
        .visible_message_page(conversation, fixture.retry_branch, None, 500)
        .unwrap();
    assert_eq!(all.messages, vec![fixture.root_owner, fixture.retry_owner]);
    assert!(
        !all.messages
            .iter()
            .any(|message| message.message_id == fixture.discarded_assistant.message_id)
    );
    assert!(
        store
            .visible_message_page(ConversationId::new(), fixture.retry_branch, None, 1)
            .is_err()
    );
    assert!(
        store
            .visible_message_page(conversation, fixture.retry_branch, None, 0)
            .is_err()
    );
}

impl Fixture {
    fn new() -> (Self, MemoryStore) {
        Self::with_owner_text("Keep the raw owner goal exactly.")
    }

    fn with_owner_text(owner_text: &str) -> (Self, MemoryStore) {
        let root = TempDir::new().expect("temporary root");
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let conversation_id = ConversationId::new();
        let root_branch = BranchId::new();
        let retry_branch = BranchId::new();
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
                initial_branch_id: root_branch,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 1_800_000_000_000,
            })
            .expect("conversation");
        let (root_owner, _, _) = store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: MessageId::new(),
                    conversation_id,
                    branch_id: root_branch,
                    role: MessageRole::Owner,
                    content: owner_text.into(),
                    occurred_at_ms: 1_800_000_000_010,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                1_800_000_000_000,
            )
            .expect("root owner message");
        let discarded_assistant = store
            .append_message(&NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id: root_branch,
                role: MessageRole::Assistant,
                content: "This response is superseded by a retry branch.".into(),
                occurred_at_ms: 1_800_000_000_020,
                parent_message_id: Some(root_owner.message_id),
                retry_of_message_id: None,
                edit_of_message_id: None,
            })
            .expect("discarded assistant message");
        store
            .fork_branch(
                conversation_id,
                retry_branch,
                root_branch,
                root_owner.message_id,
                1_800_000_000_030,
            )
            .expect("retry branch");
        let (retry_owner, _, _) = store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: MessageId::new(),
                    conversation_id,
                    branch_id: retry_branch,
                    role: MessageRole::Owner,
                    content: "Use the corrected retry route and retain the open check.".into(),
                    occurred_at_ms: 1_800_000_000_040,
                    parent_message_id: Some(root_owner.message_id),
                    retry_of_message_id: Some(discarded_assistant.message_id),
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                1_800_000_000_000,
            )
            .expect("retry owner message");
        (
            Self {
                _root: root,
                database,
                evidence,
                scope,
                root_branch,
                retry_branch,
                root_owner,
                discarded_assistant,
                retry_owner,
            },
            store,
        )
    }

    fn valid_compaction_draft(
        &self,
        expected_previous: Option<&CompactionRevision>,
        derived_content: &str,
    ) -> CompactionDraft {
        CompactionDraft {
            compaction_id: CompactionId::new(),
            expected_previous: expected_previous.map(|record| {
                local_ai_memory::CompactionRevisionRef {
                    compaction_id: record.compaction_id,
                    version: record.version,
                    integrity_sha256: record.integrity_sha256,
                }
            }),
            scope: self.scope.clone(),
            conversation_id: self.scope.conversation_id.expect("conversation"),
            branch_id: self.retry_branch,
            through_seq: self.retry_owner.seq,
            blocks: vec![
                CompactionBlockDraft {
                    block_id: CompactionBlockId::new(),
                    kind: CompactionBlockKind::Goal,
                    fidelity: CompactionFidelity::Exact,
                    content: self.root_owner.content.clone(),
                    source_message_ids: vec![self.root_owner.message_id],
                },
                CompactionBlockDraft {
                    block_id: CompactionBlockId::new(),
                    kind: CompactionBlockKind::OpenLoop,
                    fidelity: CompactionFidelity::Derived,
                    content: derived_content.into(),
                    source_message_ids: vec![self.retry_owner.message_id],
                },
            ],
            created_at_ms: 1_800_000_000_100,
        }
    }
}

#[test]
fn compaction_preserves_raw_font_url_and_reopens_without_heuristic_rejection() {
    let raw = r#"{"html":"<link href=\"https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap\">"}"#;
    let (fixture, mut store) = Fixture::with_owner_text(raw);
    let draft = fixture.valid_compaction_draft(None, "Keep the original font URL.");
    let event_id = EventId::new();
    let published = store.publish_compaction(&draft, event_id).unwrap();
    assert_eq!(published.blocks[0].content, raw);
    assert_eq!(published.blocks[0].fidelity, CompactionFidelity::Exact);
    drop(store);
    let mut reopened = MemoryStore::open(&fixture.database, 2).unwrap();
    assert_eq!(
        reopened.publish_compaction(&draft, event_id).unwrap(),
        published
    );
    assert!(reopened.logical_integrity_report(&fixture.evidence).is_ok());
}

fn compaction_source(record: &CompactionRevision) -> WorkingContextSourceRef {
    WorkingContextSourceRef {
        domain: WorkingContextSourceDomain::Compaction,
        source_id: record.compaction_id.to_string(),
        version: Some(record.version),
        integrity_sha256: record.integrity_sha256,
    }
}

fn artifact_draft(
    fixture: &Fixture,
    artifact_id: WorkingContextArtifactId,
    compaction: &CompactionRevision,
    content: &str,
    expires_at_ms: Option<i64>,
) -> WorkingContextArtifactDraft {
    WorkingContextArtifactDraft {
        artifact_id,
        scope: fixture.scope.clone(),
        applicability: ClaimApplicability {
            task_id: None,
            branch_id: Some(fixture.retry_branch),
            workspace_revision: Some("workspace-revision-a".into()),
        },
        kind: WorkingContextArtifactKind::ConversationArchive,
        content: content.into(),
        sources: vec![compaction_source(compaction)],
        created_at_ms: 1_800_000_000_200,
        expires_at_ms,
    }
}

#[test]
fn compaction_is_branch_exact_reversible_restart_safe_and_compare_and_swap_bound() {
    let (fixture, mut store) = Fixture::new();

    let mut missing = fixture.valid_compaction_draft(None, "Retry route remains open.");
    missing.blocks.pop();
    assert!(matches!(
        store.publish_compaction(&missing, EventId::new()),
        Err(MemoryStoreError::InvalidInput(
            "incomplete compaction source coverage"
        ))
    ));

    let mut wrong_exact = fixture.valid_compaction_draft(None, "Retry route remains open.");
    wrong_exact.blocks[0].content = "invented exact text".into();
    assert!(matches!(
        store.publish_compaction(&wrong_exact, EventId::new()),
        Err(MemoryStoreError::InvalidInput(
            "exact compaction block fidelity"
        ))
    ));

    let mut discarded_branch_source =
        fixture.valid_compaction_draft(None, "Retry route remains open.");
    discarded_branch_source.blocks[1]
        .source_message_ids
        .push(fixture.discarded_assistant.message_id);
    assert!(matches!(
        store.publish_compaction(&discarded_branch_source, EventId::new()),
        Err(MemoryStoreError::NotFound)
    ));

    let first_draft = fixture.valid_compaction_draft(None, "Retry route remains open.");
    let first_event = EventId::new();
    let first = store
        .publish_compaction(&first_draft, first_event)
        .expect("first compaction");
    assert_eq!(first.version, 1);
    assert_eq!(first.source_message_count, 2);
    assert!(first.advisory_only);
    assert_eq!(first.blocks[0].content, fixture.root_owner.content);
    assert_eq!(
        first.blocks[0].sources[0].message_id,
        fixture.root_owner.message_id
    );

    let stale_draft = fixture.valid_compaction_draft(Some(&first), "stale writer");
    let second_draft =
        fixture.valid_compaction_draft(Some(&first), "Revised retry route remains open.");
    let second_event = EventId::new();
    let second = store
        .publish_compaction(&second_draft, second_event)
        .expect("second compaction");
    assert_eq!(second.version, 2);
    assert_eq!(
        second.previous.expect("previous").compaction_id,
        first.compaction_id
    );
    assert!(matches!(
        store.publish_compaction(&stale_draft, EventId::new()),
        Err(MemoryStoreError::StaleRevision)
    ));

    drop(store);
    let mut store = MemoryStore::open(&fixture.database, 1_800_000_000_300).expect("restart store");
    assert_eq!(
        store.publish_compaction(&first_draft, first_event).unwrap(),
        first
    );
    assert_eq!(
        store
            .publish_compaction(&second_draft, second_event)
            .unwrap(),
        second
    );
    assert!(matches!(
        store.publish_compaction(&first_draft, EventId::new()),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut changed = first_draft;
    changed.blocks[1].content =
        "changed summary must not replace an already published result".into();
    assert!(matches!(
        store.publish_compaction(&changed, first_event),
        Err(MemoryStoreError::StaleRevision)
    ));
    let resumed = store
        .current_compaction(
            &fixture.scope,
            fixture.scope.conversation_id.expect("conversation"),
            fixture.retry_branch,
        )
        .expect("resumed compaction");
    assert_eq!(resumed, second);
    assert!(matches!(
        store.current_compaction(
            &fixture.scope,
            fixture.scope.conversation_id.expect("conversation"),
            fixture.root_branch,
        ),
        Err(MemoryStoreError::NotFound)
    ));
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("logical audit");
    assert_eq!(report.compaction_revisions, 2);
    assert_eq!(report.compaction_heads, 1);
    assert_eq!(report.compaction_events, 2);
}

#[test]
#[allow(clippy::too_many_lines)] // One lifecycle test preserves the exact artifact lineage.
fn working_context_is_deterministic_scope_bound_lifecycle_bound_and_corruption_closed() {
    let (fixture, mut store) = Fixture::new();
    let compaction = store
        .publish_compaction(
            &fixture.valid_compaction_draft(None, "Retry route remains open."),
            EventId::new(),
        )
        .expect("compaction");
    let content = "Typed derived context.\nRaw messages remain authoritative.\n";
    let first = store
        .publish_working_context_artifact(
            &artifact_draft(
                &fixture,
                WorkingContextArtifactId::new(),
                &compaction,
                content,
                None,
            ),
            EventId::new(),
            &fixture.evidence,
        )
        .expect("first artifact");
    let second = store
        .publish_working_context_artifact(
            &artifact_draft(
                &fixture,
                WorkingContextArtifactId::new(),
                &compaction,
                content,
                None,
            ),
            EventId::new(),
            &fixture.evidence,
        )
        .expect("second artifact");
    assert_eq!(first.content_sha256, second.content_sha256);
    assert_eq!(first.compressed_sha256, second.compressed_sha256);
    assert_eq!(first.compressed_bytes, second.compressed_bytes);
    let compressed =
        fs::read(fixture.evidence.object_path(first.compressed_sha256)).expect("compressed bytes");
    assert_eq!(&compressed[..10], &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);

    let applicability = ClaimApplicability {
        task_id: None,
        branch_id: Some(fixture.retry_branch),
        workspace_revision: Some("workspace-revision-a".into()),
    };
    let (loaded, decoded) = store
        .read_working_context_artifact(
            first.artifact_id,
            &fixture.scope,
            &applicability,
            1_800_000_000_250,
            &fixture.evidence,
        )
        .expect("artifact read");
    assert_eq!(loaded, first);
    assert_eq!(decoded, content);
    let mut wrong_scope = fixture.scope.clone();
    wrong_scope.owner_id = OwnerId::new();
    assert!(matches!(
        store.read_working_context_artifact(
            first.artifact_id,
            &wrong_scope,
            &applicability,
            1_800_000_000_250,
            &fixture.evidence,
        ),
        Err(MemoryStoreError::NotFound)
    ));

    let expiring = store
        .publish_working_context_artifact(
            &artifact_draft(
                &fixture,
                WorkingContextArtifactId::new(),
                &compaction,
                "expiring context",
                Some(1_800_000_000_300),
            ),
            EventId::new(),
            &fixture.evidence,
        )
        .expect("expiring artifact");
    assert!(matches!(
        store.read_working_context_artifact(
            expiring.artifact_id,
            &fixture.scope,
            &applicability,
            1_800_000_000_300,
            &fixture.evidence,
        ),
        Err(MemoryStoreError::WorkingContextUnavailable {
            status: WorkingContextArtifactStatus::Expired
        })
    ));

    let evicted = store
        .transition_working_context_artifact(
            fixture.scope.owner_id,
            &WorkingContextArtifactTransition {
                artifact_id: first.artifact_id,
                expected_integrity_sha256: first.integrity_sha256,
                expected_status: WorkingContextArtifactStatus::Active,
                new_status: WorkingContextArtifactStatus::Evicted,
                event_id: EventId::new(),
                occurred_at_ms: 1_800_000_000_400,
            },
        )
        .expect("evict artifact");
    assert_eq!(evicted.status, WorkingContextArtifactStatus::Evicted);
    assert!(matches!(
        store.read_working_context_artifact(
            first.artifact_id,
            &fixture.scope,
            &applicability,
            1_800_000_000_500,
            &fixture.evidence,
        ),
        Err(MemoryStoreError::WorkingContextUnavailable {
            status: WorkingContextArtifactStatus::Evicted
        })
    ));
    assert!(matches!(
        store.transition_working_context_artifact(
            fixture.scope.owner_id,
            &WorkingContextArtifactTransition {
                artifact_id: first.artifact_id,
                expected_integrity_sha256: first.integrity_sha256,
                expected_status: WorkingContextArtifactStatus::Active,
                new_status: WorkingContextArtifactStatus::Deleted,
                event_id: EventId::new(),
                occurred_at_ms: 1_800_000_000_500,
            },
        ),
        Err(MemoryStoreError::StaleRevision)
    ));

    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("artifact logical audit");
    assert_eq!(report.working_context_artifacts, 3);
    assert_eq!(report.working_context_artifact_sources, 3);
    assert_eq!(report.working_context_artifact_events, 4);
    drop(store);

    let store = MemoryStore::open(&fixture.database, 1_800_000_000_600).expect("restart store");
    let (_, resumed) = store
        .read_working_context_artifact(
            second.artifact_id,
            &fixture.scope,
            &applicability,
            1_800_000_000_600,
            &fixture.evidence,
        )
        .expect("restart artifact read");
    assert_eq!(resumed, content);
    let compressed_path = fixture.evidence.object_path(second.compressed_sha256);
    let mut corrupt = fs::read(&compressed_path).expect("read compressed object");
    corrupt[12] ^= 0x40;
    fs::write(&compressed_path, corrupt).expect("corrupt compressed object");
    assert!(
        store
            .read_working_context_artifact(
                second.artifact_id,
                &fixture.scope,
                &applicability,
                1_800_000_000_700,
                &fixture.evidence,
            )
            .is_err()
    );
    assert!(store.logical_integrity_report(&fixture.evidence).is_err());
}

#[test]
fn raw_message_sources_follow_branch_visibility_and_unicode_round_trips() {
    let (fixture, mut store) = Fixture::new();
    let applicability = ClaimApplicability {
        task_id: None,
        branch_id: Some(fixture.retry_branch),
        workspace_revision: Some("workspace-revision-unicode".into()),
    };
    let source = WorkingContextSourceRef {
        domain: WorkingContextSourceDomain::Message,
        source_id: fixture.root_owner.message_id.to_string(),
        version: None,
        integrity_sha256: fixture.root_owner.integrity_sha256,
    };
    let content = "Résumé: 東京の確認事項 🚀\nThe ancestor message is visible on the retry branch.";
    let artifact = store
        .publish_working_context_artifact(
            &WorkingContextArtifactDraft {
                artifact_id: WorkingContextArtifactId::new(),
                scope: fixture.scope.clone(),
                applicability: applicability.clone(),
                kind: WorkingContextArtifactKind::ConversationArchive,
                content: content.into(),
                sources: vec![source],
                created_at_ms: 1_800_000_000_200,
                expires_at_ms: None,
            },
            EventId::new(),
            &fixture.evidence,
        )
        .expect("ancestor-backed Unicode artifact");
    let (_, decoded) = store
        .read_working_context_artifact(
            artifact.artifact_id,
            &fixture.scope,
            &applicability,
            1_800_000_000_300,
            &fixture.evidence,
        )
        .expect("Unicode artifact read");
    assert_eq!(decoded, content);

    let discarded = WorkingContextSourceRef {
        domain: WorkingContextSourceDomain::Message,
        source_id: fixture.discarded_assistant.message_id.to_string(),
        version: None,
        integrity_sha256: fixture.discarded_assistant.integrity_sha256,
    };
    assert!(matches!(
        store.publish_working_context_artifact(
            &WorkingContextArtifactDraft {
                artifact_id: WorkingContextArtifactId::new(),
                scope: fixture.scope.clone(),
                applicability,
                kind: WorkingContextArtifactKind::ConversationArchive,
                content: "This must not admit a discarded branch source.".into(),
                sources: vec![discarded],
                created_at_ms: 1_800_000_000_400,
                expires_at_ms: None,
            },
            EventId::new(),
            &fixture.evidence,
        ),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("Unicode logical audit");
    assert_eq!(report.working_context_artifacts, 1);
}

#[test]
#[allow(clippy::too_many_lines)] // Exact historical schema fixture stays auditable in one place.
fn exact_version_one_database_upgrades_to_current_schema_offline() {
    let root = TempDir::new().expect("migration root");
    let database = root.path().join("memory.sqlite3");
    let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
    drop(MemoryStore::open(&database, 100).expect("create current schema"));

    let connection = Connection::open(&database).expect("open migration fixture");
    connection
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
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
             DROP TABLE knowledge_fts_rows;
             DROP TABLE memory_fts_rows;
             DROP TABLE knowledge_fts;
             DROP TABLE memory_fts;
             CREATE VIRTUAL TABLE memory_fts USING fts5(
                 stable_id UNINDEXED, version UNINDEXED, content,
                 tokenize='unicode61 remove_diacritics 2'
             );
             CREATE VIRTUAL TABLE knowledge_fts USING fts5(
                 stable_id UNINDEXED, version UNINDEXED, content,
                 tokenize='unicode61 remove_diacritics 2'
             );
             DROP TABLE conversation_deletion_tombstones;
             DROP TABLE memory_storage_quota_events;
             DROP TABLE memory_storage_quotas;
             DROP TABLE retrieval_audits;
             DROP TABLE working_context_artifact_events;
             DROP TABLE working_context_artifact_heads;
             DROP TABLE working_context_artifact_sources;
             DROP TABLE working_context_artifacts;
             DROP TABLE compaction_events;
             DROP TABLE compaction_heads;
             DROP TABLE compaction_blocks;
             DROP TABLE compaction_revisions;
             DELETE FROM schema_migrations WHERE version >= 2;
             PRAGMA user_version = 1;",
        )
        .expect("reduce fixture to exact version one");
    drop(connection);

    let store = MemoryStore::open(&database, 200).expect("upgrade version one");
    let report = store
        .logical_integrity_report(&evidence)
        .expect("upgraded logical audit");
    assert_eq!(report.compaction_revisions, 0);
    assert_eq!(report.working_context_artifacts, 0);
    drop(store);

    let connection = Connection::open(&database).expect("inspect upgraded schema");
    let user_version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("user version");
    let migrations: i64 = connection
        .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .expect("migration count");
    let immutable_triggers: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema
             WHERE type = 'trigger' AND name IN (
                'compaction_revisions_no_update',
                'working_context_artifacts_no_update',
                'working_context_artifact_heads_no_delete',
                'retrieval_audits_no_update',
                'memory_storage_quotas_no_delete',
                'conversation_deletion_tombstones_no_delete'
             )",
            [],
            |row| row.get(0),
        )
        .expect("immutable triggers");
    let nested_model_turn_schema: String = connection
        .query_row(
            "SELECT sql FROM sqlite_schema
             WHERE type = 'table' AND name = 'nested_model_turn_bindings'",
            [],
            |row| row.get(0),
        )
        .expect("nested model turn schema");
    assert_eq!(user_version, 28);
    assert_eq!(migrations, 28);
    assert_eq!(immutable_triggers, 6);
    assert!(nested_model_turn_schema.contains("research_coverage_plan"));
    assert!(nested_model_turn_schema.contains("research_coverage_assess"));
    assert!(nested_model_turn_schema.contains("research_scout"));
}
