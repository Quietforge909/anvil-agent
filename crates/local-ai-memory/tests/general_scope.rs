//! General is an exact private conversation scope, never a project wildcard.
use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, InboxEntryId, KnowledgeId, MemoryId,
    MessageId, OwnerId, ProfileId, ProjectId, TaskId,
};
use local_ai_memory::{
    ClaimApplicability, ContextScope, ConversationCreate, Disposition, DispositionKind,
    KnowledgeDraft, KnowledgeTransition, MemoryAuthority, MemoryDraft, MemoryKind, MemoryScope,
    MemoryState, MemoryStore, MessageRole, NewMessage, RecordSource, RetentionPolicy,
    RetrievalQuery, SourceType,
};
use local_ai_store::EvidenceStore;

fn conversation(
    store: &mut MemoryStore,
    owner: OwnerId,
    profile: ProfileId,
    project: Option<ProjectId>,
) -> (ContextScope, BranchId, RecordSource) {
    let id = ConversationId::new();
    let branch = BranchId::new();
    let scope = ContextScope {
        owner_id: owner,
        profile_id: Some(profile),
        project_id: project,
        conversation_id: Some(id),
    };
    store
        .create_conversation(&ConversationCreate {
            conversation_id: id,
            initial_branch_id: branch,
            scope: scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms: 100,
        })
        .unwrap();
    let (message, inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id: id,
                branch_id: branch,
                role: MessageRole::Owner,
                content: "Remember this chat's private General facts.".into(),
                occurred_at_ms: 110,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            100,
        )
        .unwrap();
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::Control,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: 111,
                rationale: "explicit owner memory authorization".into(),
            },
            &scope,
        )
        .unwrap();
    (
        scope,
        branch,
        RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: message.message_id.to_string(),
            source_sha256: message.integrity_sha256,
            provenance: "exact General owner source".into(),
        },
    )
}
fn draft(
    scope: ContextScope,
    kind: MemoryScope,
    source: RecordSource,
    applicability: ClaimApplicability,
    text: &str,
) -> MemoryDraft {
    MemoryDraft {
        memory_id: MemoryId::new(),
        expected_prior: None,
        scope_kind: kind,
        scope,
        applicability,
        kind: MemoryKind::Fact,
        content: text.into(),
        sources: vec![source],
        provenance: "General scope qualification".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms: 200,
        observed_at_ms: 200,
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
fn query(scope: ContextScope, applicability: ClaimApplicability, text: &str) -> RetrievalQuery {
    RetrievalQuery {
        scope,
        applicability,
        text: text.into(),
        limit: 20,
        applicable_at_ms: 1000,
        include_memory: true,
        include_new_knowledge: true,
    }
}
#[test]
fn general_fts_exact_and_task_recall_isolate_project_profile_conversation_branch_and_workspace() {
    let root = tempfile::tempdir().unwrap();
    let database = root.path().join("memory.db");
    let mut store = MemoryStore::open(&database, 1).unwrap();
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let owner = OwnerId::new();
    let profile = ProfileId::new();
    let (general, branch, source) = conversation(&mut store, owner, profile, None);
    let (other_general, other_branch, _) = conversation(&mut store, owner, profile, None);
    let (project, project_branch, project_source) =
        conversation(&mut store, owner, profile, Some(ProjectId::new()));
    let (other_profile, _, _) = conversation(&mut store, owner, ProfileId::new(), None);
    let app = ClaimApplicability {
        task_id: None,
        branch_id: Some(branch),
        workspace_revision: Some("general-desktop-root-revision".into()),
    };
    let memory = draft(
        general.clone(),
        MemoryScope::Conversation,
        source.clone(),
        app.clone(),
        "generalisolationbeacon private General fact",
    );
    let memory_id = memory.memory_id;
    store.remember_owner(&memory, EventId::new()).unwrap();
    let raw = evidence
        .put_bytes(b"generalisolationbeacon original external evidence")
        .unwrap();
    let knowledge = KnowledgeDraft {
        knowledge_id: KnowledgeId::new(),
        scope: general.clone(),
        applicability: app.clone(),
        kind: MemoryKind::Fact,
        content: "generalisolationbeacon private General knowledge".into(),
        sources: vec![RecordSource {
            source_type: SourceType::WebSnapshot,
            source_id: "web:general-source".into(),
            source_sha256: raw.sha256,
            provenance: "original bounded evidence".into(),
        }],
        provenance: "General external knowledge scope".into(),
        derivation: None,
        created_at_ms: 210,
        observed_at_ms: 210,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    };
    let proposed = store
        .propose_knowledge(&knowledge, EventId::new(), &evidence)
        .unwrap();
    store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id: knowledge.knowledge_id,
            expected_version: proposed.version,
            expected_integrity_sha256: proposed.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: owner,
            event_id: EventId::new(),
            occurred_at_ms: 220,
        })
        .unwrap();
    let project_app = ClaimApplicability {
        branch_id: Some(project_branch),
        workspace_revision: Some("project-root".into()),
        task_id: None,
    };
    let project_fact = draft(
        project.clone(),
        MemoryScope::Conversation,
        project_source,
        project_app.clone(),
        "projectisolationbeacon normal project fact",
    );
    store.remember_owner(&project_fact, EventId::new()).unwrap();
    let correct = query(general.clone(), app.clone(), "generalisolationbeacon");
    assert_eq!(store.retrieve(&correct).unwrap().len(), 2);
    assert!(
        store
            .retrieve_memory_exact(memory_id, &general, &app, 1000)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .retrieve_knowledge_exact(knowledge.knowledge_id, &general, &app, 1000)
            .unwrap()
            .is_some()
    );
    let mut forged_project = general.clone();
    forged_project.project_id = project.project_id;
    let mut foreign_owner = general.clone();
    foreign_owner.owner_id = OwnerId::new();
    let mut profile_only = general.clone();
    profile_only.conversation_id = None;
    let scopes = [
        other_general,
        project.clone(),
        other_profile,
        forged_project,
        foreign_owner,
    ];
    for scope in scopes {
        assert!(
            store
                .retrieve(&query(
                    scope.clone(),
                    ClaimApplicability::default(),
                    "generalisolationbeacon"
                ))
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .retrieve_memory_exact(memory_id, &scope, &app, 1000)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .retrieve_knowledge_exact(knowledge.knowledge_id, &scope, &app, 1000)
                .unwrap()
                .is_none()
        );
    }
    // A profile-wide query cannot carry a private branch/workspace qualifier.
    // Test its valid unqualified form; malformed qualifiers remain rejected.
    assert!(
        store
            .retrieve(&query(
                profile_only.clone(),
                ClaimApplicability::default(),
                "generalisolationbeacon"
            ))
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .retrieve_memory_exact(
                memory_id,
                &profile_only,
                &ClaimApplicability::default(),
                1000
            )
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .retrieve_knowledge_exact(
                knowledge.knowledge_id,
                &profile_only,
                &ClaimApplicability::default(),
                1000
            )
            .unwrap()
            .is_none()
    );
    let wrong_branch = ClaimApplicability {
        branch_id: Some(other_branch),
        ..app.clone()
    };
    let wrong_workspace = ClaimApplicability {
        workspace_revision: Some("another-root-revision".into()),
        ..app.clone()
    };
    for wrong in [wrong_branch, wrong_workspace] {
        assert!(
            store
                .retrieve(&query(
                    general.clone(),
                    wrong.clone(),
                    "generalisolationbeacon"
                ))
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .retrieve_memory_exact(memory_id, &general, &wrong, 1000)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .retrieve_knowledge_exact(knowledge.knowledge_id, &general, &wrong, 1000)
                .unwrap()
                .is_none()
        );
    }
    assert!(
        store
            .retrieve(&query(
                general.clone(),
                app.clone(),
                "projectisolationbeacon"
            ))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .retrieve(&query(project, project_app, "projectisolationbeacon"))
            .unwrap()
            .len(),
        1
    );
    let task_app = ClaimApplicability {
        task_id: Some(TaskId::new()),
        ..app.clone()
    };
    let task = draft(
        general.clone(),
        MemoryScope::Task,
        source,
        task_app.clone(),
        "generaltaskbeacon private task continuity",
    );
    store.remember_owner(&task, EventId::new()).unwrap();
    assert_eq!(
        store
            .retrieve(&query(
                general.clone(),
                task_app.clone(),
                "generaltaskbeacon"
            ))
            .unwrap()
            .len(),
        1
    );
    let wrong_task = ClaimApplicability {
        task_id: Some(TaskId::new()),
        ..task_app
    };
    assert!(
        store
            .retrieve(&query(general.clone(), wrong_task, "generaltaskbeacon"))
            .unwrap()
            .is_empty()
    );
    store.logical_integrity_report(&evidence).unwrap();
    drop(store);
    let reopened = MemoryStore::open(database, 1001).unwrap();
    assert_eq!(reopened.retrieve(&correct).unwrap().len(), 2);
    reopened.logical_integrity_report(&evidence).unwrap();
}

#[test]
fn general_needs_a_profile_and_conversation_and_cannot_impersonate_project_memory() {
    let root = tempfile::tempdir().unwrap();
    let mut store = MemoryStore::open(root.path().join("memory.db"), 1).unwrap();
    let owner = OwnerId::new();
    let profile = ProfileId::new();
    let (scope, branch, source) = conversation(&mut store, owner, profile, None);
    let mut no_profile = scope.clone();
    no_profile.profile_id = None;
    assert!(
        store
            .retrieve(&query(
                no_profile.clone(),
                ClaimApplicability::default(),
                "beacon"
            ))
            .is_err()
    );
    let id = ConversationId::new();
    no_profile.conversation_id = Some(id);
    assert!(
        store
            .create_conversation(&ConversationCreate {
                conversation_id: id,
                initial_branch_id: BranchId::new(),
                scope: no_profile,
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 120
            })
            .is_err()
    );
    let wrong_project = draft(
        scope.clone(),
        MemoryScope::Project,
        source.clone(),
        ClaimApplicability::default(),
        "general cannot become a project",
    );
    assert!(
        store
            .remember_owner(&wrong_project, EventId::new())
            .is_err()
    );
    let (foreign, foreign_branch, _) = conversation(&mut store, owner, profile, None);
    let wrong_branch = draft(
        scope.clone(),
        MemoryScope::Conversation,
        source.clone(),
        ClaimApplicability {
            branch_id: Some(foreign_branch),
            ..Default::default()
        },
        "foreign branch is never admitted",
    );
    assert!(store.remember_owner(&wrong_branch, EventId::new()).is_err());
    let mut no_conversation = scope;
    no_conversation.conversation_id = None;
    assert!(
        store
            .retrieve(&query(
                no_conversation,
                ClaimApplicability {
                    branch_id: Some(branch),
                    ..Default::default()
                },
                "beacon"
            ))
            .is_err()
    );
    assert_ne!(foreign.conversation_id, Some(id));
}

#[test]
fn general_hot_topic_candidate_count_and_content_are_exactly_scoped() {
    use local_ai_core::CurationLeaseId;
    use local_ai_memory::{
        CurationPolicy, CurationProposal, CurationRelation, HotTopicManifestRequest,
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = MemoryStore::open(root.path().join("memory.db"), 1).unwrap();
    let owner = OwnerId::new();
    let profile = ProfileId::new();
    let (scope, branch, source) = conversation(&mut store, owner, profile, None);
    let (other, _, _) = conversation(&mut store, owner, profile, None);
    let conversation_id = scope.conversation_id.unwrap();
    let (_, inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id: branch,
                role: MessageRole::Owner,
                content: "Keep this General hot topic private to this chat.".into(),
                occurred_at_ms: 120,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            100,
        )
        .unwrap();
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::AnswerOnly,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: 121,
                rationale: "topic batch eligibility".into(),
            },
            &scope,
        )
        .unwrap();
    let policy = CurationPolicy {
        minimum_owner_messages: 2,
        idle_interval_ms: 10,
        lease_duration_ms: 1000,
        maximum_messages_per_batch: 4,
        candidate_ttl_ms: 10000,
    };
    let lease = store
        .claim_conversation_owner_curation(
            &scope,
            CurationLeaseId::new(),
            EventId::new(),
            300,
            policy,
        )
        .unwrap()
        .unwrap();
    let source_message: MessageId =
        serde_json::from_value(serde_json::json!(source.source_id)).unwrap();
    let app = ClaimApplicability {
        branch_id: Some(branch),
        workspace_revision: Some("general-root-state".into()),
        task_id: None,
    };
    store
        .settle_curation(
            lease.lease_id,
            EventId::new(),
            &[CurationProposal {
                topic_key: "general-private-hot-topic".into(),
                relation: CurationRelation::New,
                scope_kind: MemoryScope::Conversation,
                kind: MemoryKind::Preference,
                content: "generaltopicbeacon exact private General preference".into(),
                source_message_ids: vec![source_message],
                confidence_micros: 900000,
                importance_micros: 800000,
                confidence_reason: "exact explicit owner source".into(),
            }],
            &app,
            301,
            policy,
        )
        .unwrap();
    let request = HotTopicManifestRequest {
        scope: scope.clone(),
        applicability: app.clone(),
        applicable_at_ms: 400,
        maximum_entries: 10,
        maximum_utf8_bytes: 2048,
    };
    let own = store.build_hot_topic_manifest(&request).unwrap();
    assert_eq!(own.candidate_entry_count, 1);
    assert_eq!(own.entries.len(), 1);
    let mut forged_project = scope.clone();
    forged_project.project_id = Some(ProjectId::new());
    let mut wrong_profile = scope.clone();
    wrong_profile.profile_id = Some(ProfileId::new());
    for foreign in [other, forged_project, wrong_profile] {
        let result = store
            .build_hot_topic_manifest(&HotTopicManifestRequest {
                scope: foreign,
                ..request.clone()
            })
            .unwrap();
        assert_eq!(result.candidate_entry_count, 0);
        assert!(result.entries.is_empty());
    }
    for wrong in [
        ClaimApplicability {
            branch_id: Some(BranchId::new()),
            ..app.clone()
        },
        ClaimApplicability {
            workspace_revision: Some("another-root".into()),
            ..app
        },
    ] {
        let result = store
            .build_hot_topic_manifest(&HotTopicManifestRequest {
                applicability: wrong,
                ..request.clone()
            })
            .unwrap();
        assert_eq!(result.candidate_entry_count, 0);
        assert!(result.entries.is_empty());
    }
}
