use local_ai_core::{
    BranchId, ConversationId, CurationLeaseId, DispositionId, EventId, InboxEntryId, MessageId,
    OwnerId, ProfileId, ProjectId,
};
use local_ai_memory::{
    ClaimApplicability, ContextScope, ConversationCreate, CurationPolicy, CurationProposal,
    CurationRelation, Disposition, DispositionKind, HotTopicManifestRequest, MemoryControlsUpdate,
    MemoryKind, MemoryScope, MemoryStore, MemoryStoreError, MessageRole, NewMessage,
    SourceDeletionRequest,
};
use local_ai_store::EvidenceStore;
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
    database_path: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = TempDir::new().expect("temporary root");
        Self {
            database_path: root.path().join("memory.sqlite3"),
            root,
        }
    }
}

fn scope(
    owner_id: OwnerId,
    profile_id: ProfileId,
    project_id: ProjectId,
    conversation_id: ConversationId,
) -> ContextScope {
    ContextScope {
        owner_id,
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        conversation_id: Some(conversation_id),
    }
}

fn policy() -> CurationPolicy {
    CurationPolicy {
        minimum_owner_messages: 2,
        idle_interval_ms: 10,
        lease_duration_ms: 1_000,
        maximum_messages_per_batch: 4,
        candidate_ttl_ms: 10_000,
    }
}

fn commit_disposition(
    store: &mut MemoryStore,
    scope: &ContextScope,
    inbox_entry_id: InboxEntryId,
    kind: DispositionKind,
    occurred_at_ms: i64,
) {
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id,
                kind,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms,
                rationale: "hot-manifest qualification disposition".into(),
            },
            scope,
        )
        .expect("commit disposition");
}

#[allow(clippy::too_many_arguments)] // A batch is bound to one exact controller scope and time.
fn settle_topic_batch(
    store: &mut MemoryStore,
    scope: &ContextScope,
    branch_id: BranchId,
    topics: &[(String, MemoryScope)],
    applicability: &ClaimApplicability,
    explicit_owner: bool,
    base_time_ms: i64,
) {
    let conversation_id = scope.conversation_id.expect("conversation scope");
    store
        .create_conversation(&ConversationCreate {
            conversation_id,
            initial_branch_id: branch_id,
            scope: scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms: base_time_ms,
        })
        .expect("create topic conversation");
    let (source, source_inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: "Please remember the bounded topic fixtures.".into(),
                occurred_at_ms: base_time_ms + 10,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            base_time_ms,
        )
        .expect("source message");
    let (_, eligibility_inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: "Continue with the memory qualification.".into(),
                occurred_at_ms: base_time_ms + 20,
                parent_message_id: Some(source.message_id),
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            base_time_ms,
        )
        .expect("eligibility message");
    commit_disposition(
        store,
        scope,
        source_inbox.inbox_entry_id,
        if explicit_owner {
            DispositionKind::Control
        } else {
            DispositionKind::AnswerOnly
        },
        base_time_ms + 21,
    );
    commit_disposition(
        store,
        scope,
        eligibility_inbox.inbox_entry_id,
        DispositionKind::AnswerOnly,
        base_time_ms + 22,
    );
    let lease = store
        .claim_curation(
            CurationLeaseId::new(),
            EventId::new(),
            base_time_ms + 100,
            policy(),
        )
        .expect("claim topic batch")
        .expect("topic batch is eligible");
    assert_eq!(lease.conversation_id, conversation_id);
    let proposals = topics
        .iter()
        .map(|(topic_key, scope_kind)| CurationProposal {
            topic_key: topic_key.clone(),
            relation: CurationRelation::New,
            scope_kind: *scope_kind,
            kind: MemoryKind::Preference,
            content: format!("Detailed claim text for {topic_key}."),
            source_message_ids: vec![source.message_id],
            confidence_micros: 900_000,
            importance_micros: 800_000,
            confidence_reason: "exact owner-source fixture".into(),
        })
        .collect::<Vec<_>>();
    let settled = store
        .settle_curation(
            lease.lease_id,
            EventId::new(),
            &proposals,
            applicability,
            base_time_ms + 101,
            policy(),
        )
        .expect("settle topic batch");
    assert_eq!(settled.len(), topics.len());
}

fn manifest_request(
    scope: ContextScope,
    applicability: ClaimApplicability,
    maximum_entries: u32,
    maximum_utf8_bytes: u32,
) -> HotTopicManifestRequest {
    HotTopicManifestRequest {
        scope,
        applicability,
        applicable_at_ms: 10_000,
        maximum_entries,
        maximum_utf8_bytes,
    }
}

#[test]
fn hot_manifest_filters_scope_revision_candidate_and_conversation_before_ranking() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    let owner = OwnerId::new();
    let profile = ProfileId::new();
    let project = ProjectId::new();
    let conversation = ConversationId::new();
    let branch = BranchId::new();
    let active_scope = scope(owner, profile, project, conversation);
    let applicability = ClaimApplicability {
        task_id: None,
        branch_id: Some(branch),
        workspace_revision: Some("revision-a".into()),
    };
    settle_topic_batch(
        &mut store,
        &active_scope,
        branch,
        &[
            ("anchor.profile".into(), MemoryScope::Profile),
            ("anchor.project".into(), MemoryScope::Project),
            ("anchor.conversation".into(), MemoryScope::Conversation),
            ("anchor.revision".into(), MemoryScope::Project),
        ],
        &applicability,
        true,
        100,
    );

    let other_conversation = ConversationId::new();
    settle_topic_batch(
        &mut store,
        &scope(owner, profile, project, other_conversation),
        BranchId::new(),
        &[(
            "private.other_conversation".into(),
            MemoryScope::Conversation,
        )],
        &ClaimApplicability::default(),
        true,
        1_000,
    );
    settle_topic_batch(
        &mut store,
        &scope(owner, profile, ProjectId::new(), ConversationId::new()),
        BranchId::new(),
        &[("private.other_project".into(), MemoryScope::Project)],
        &ClaimApplicability::default(),
        true,
        2_000,
    );
    settle_topic_batch(
        &mut store,
        &scope(
            OwnerId::new(),
            ProfileId::new(),
            ProjectId::new(),
            ConversationId::new(),
        ),
        BranchId::new(),
        &[("private.other_owner".into(), MemoryScope::Profile)],
        &ClaimApplicability::default(),
        true,
        3_000,
    );
    settle_topic_batch(
        &mut store,
        &scope(owner, profile, project, ConversationId::new()),
        BranchId::new(),
        &[("candidate.unreviewed".into(), MemoryScope::Profile)],
        &ClaimApplicability::default(),
        false,
        4_000,
    );

    let manifest = store
        .build_hot_topic_manifest(&manifest_request(
            active_scope,
            applicability,
            200,
            25 * 1024,
        ))
        .expect("scope-filtered manifest");
    let keys = manifest
        .entries
        .iter()
        .map(|entry| entry.topic_key.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        keys,
        vec![
            "anchor.conversation",
            "anchor.project",
            "anchor.revision",
            "anchor.profile",
        ]
    );
    assert_eq!(manifest.candidate_entry_count, 4);
    assert_eq!(manifest.omitted_entry_count, 0);
    assert!(manifest.advisory_only);
    assert!(!manifest.rendered_index.contains("Detailed claim text"));
    assert!(!manifest.rendered_index.contains("private.other"));
    assert!(!manifest.rendered_index.contains("candidate.unreviewed"));
}

#[test]
#[allow(clippy::too_many_lines)] // Exercise bounds, restart, detail, controls, and invalidation as one lifecycle.
fn bounded_manifest_is_restart_stable_and_exact_detail_fails_closed_when_stale() {
    let fixture = Fixture::new();
    let owner = OwnerId::new();
    let profile = ProfileId::new();
    let project = ProjectId::new();
    let first_scope = scope(owner, profile, project, ConversationId::new());
    let first_topics = (0..128)
        .map(|index| (format!("bulk.{index:03}"), MemoryScope::Profile))
        .collect::<Vec<_>>();
    let second_topics = (128..220)
        .map(|index| (format!("bulk.{index:03}"), MemoryScope::Profile))
        .collect::<Vec<_>>();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    settle_topic_batch(
        &mut store,
        &first_scope,
        BranchId::new(),
        &first_topics,
        &ClaimApplicability::default(),
        true,
        100,
    );
    settle_topic_batch(
        &mut store,
        &scope(owner, profile, project, ConversationId::new()),
        BranchId::new(),
        &second_topics,
        &ClaimApplicability::default(),
        true,
        1_000,
    );

    let request = manifest_request(
        first_scope.clone(),
        ClaimApplicability::default(),
        200,
        25 * 1024,
    );
    let manifest = store
        .build_hot_topic_manifest(&request)
        .expect("bounded manifest");
    assert_eq!(manifest.candidate_entry_count, 220);
    assert!(manifest.entries.len() < 200);
    assert_eq!(
        manifest.omitted_entry_count,
        220 - u64::try_from(manifest.entries.len()).expect("entry count")
    );
    assert_eq!(
        usize::try_from(manifest.rendered_utf8_bytes).expect("rendered size"),
        manifest.rendered_index.len()
    );
    assert!(manifest.rendered_utf8_bytes <= 25 * 1024);
    assert_eq!(
        manifest.rendered_index.lines().count(),
        manifest.entries.len()
    );
    assert!(!manifest.rendered_index.contains("Detailed claim text"));
    let first_entry = manifest.entries.first().expect("manifest entry").clone();
    let detail = store
        .retrieve_hot_topic_detail(&manifest, &first_entry)
        .expect("exact detail")
        .expect("current detail");
    assert_eq!(detail.stable_id, first_entry.memory.memory_id.to_string());
    assert!(detail.content.contains(&first_entry.topic_key));

    let digest_before_restart = manifest.integrity_sha256;
    let rendered_before_restart = manifest.rendered_index.clone();
    drop(store);
    let mut store = MemoryStore::open(&fixture.database_path, 2).expect("restart store");
    let after_restart = store
        .build_hot_topic_manifest(&request)
        .expect("manifest after restart");
    assert_eq!(after_restart.integrity_sha256, digest_before_restart);
    assert_eq!(after_restart.rendered_index, rendered_before_restart);

    let ten = store
        .build_hot_topic_manifest(&manifest_request(
            first_scope.clone(),
            ClaimApplicability::default(),
            10,
            25 * 1024,
        ))
        .expect("entry-bound manifest");
    assert_eq!(ten.entries.len(), 10);
    assert_eq!(ten.omitted_entry_count, 210);
    let one_line_bytes = u32::try_from(
        ten.rendered_index
            .lines()
            .next()
            .expect("first rendered line")
            .len()
            + 1,
    )
    .expect("line length");
    let no_partial_line = store
        .build_hot_topic_manifest(&manifest_request(
            first_scope.clone(),
            ClaimApplicability::default(),
            200,
            one_line_bytes - 1,
        ))
        .expect("sub-line byte budget");
    assert!(no_partial_line.entries.is_empty());
    assert!(no_partial_line.rendered_index.is_empty());
    assert_eq!(no_partial_line.omitted_entry_count, 220);

    let current_controls = store
        .memory_controls(owner, Some(profile))
        .expect("current controls");
    let disabled = store
        .update_memory_controls(&MemoryControlsUpdate {
            owner_id: owner,
            profile_id: Some(profile),
            expected_version: current_controls.version,
            expected_integrity_sha256: current_controls.integrity_sha256,
            recall_enabled: false,
            proposals_enabled: true,
            event_id: EventId::new(),
            occurred_at_ms: 11_000,
        })
        .expect("disable recall");
    let disabled_manifest = store
        .build_hot_topic_manifest(&request)
        .expect("disabled manifest");
    assert!(disabled_manifest.entries.is_empty());
    assert_eq!(disabled_manifest.candidate_entry_count, 0);
    assert!(
        store
            .retrieve_hot_topic_detail(&manifest, &first_entry)
            .expect("disabled exact detail")
            .is_none()
    );
    store
        .update_memory_controls(&MemoryControlsUpdate {
            owner_id: owner,
            profile_id: Some(profile),
            expected_version: disabled.version,
            expected_integrity_sha256: disabled.integrity_sha256,
            recall_enabled: true,
            proposals_enabled: true,
            event_id: EventId::new(),
            occurred_at_ms: 11_001,
        })
        .expect("re-enable recall");

    let detail_record = store
        .current_memory(first_entry.memory.memory_id)
        .expect("detail source record");
    let source = detail_record.sources.first().expect("detail source");
    store
        .invalidate_source(&SourceDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: owner,
            source_type: source.source_type,
            source_id: source.source_id.clone(),
            source_sha256: source.source_sha256,
            occurred_at_ms: 11_002,
        })
        .expect("invalidate exact source");
    assert!(
        store
            .retrieve_hot_topic_detail(&manifest, &first_entry)
            .expect("stale detail")
            .is_none()
    );
    let refreshed = store
        .build_hot_topic_manifest(&request)
        .expect("refreshed manifest");
    // The selected topic shared one exact owner-message source with its whole
    // 92-topic batch, so source deletion correctly removes every dependent
    // topic and leaves the independently sourced 128-topic batch.
    assert_eq!(refreshed.candidate_entry_count, 128);
    assert!(!refreshed.entries.contains(&first_entry));

    let mut tampered = refreshed.clone();
    tampered.rendered_index.push_str("forged\n");
    assert!(matches!(
        store.retrieve_hot_topic_detail(&tampered, &refreshed.entries[0]),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    store
        .logical_integrity_report(&evidence)
        .expect("hot manifest leaves canonical state sound");
}

#[test]
fn hot_manifest_rejects_oversized_contract_bounds() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    let request_scope = scope(
        OwnerId::new(),
        ProfileId::new(),
        ProjectId::new(),
        ConversationId::new(),
    );
    assert!(matches!(
        store.build_hot_topic_manifest(&manifest_request(
            request_scope.clone(),
            ClaimApplicability::default(),
            201,
            25 * 1024,
        )),
        Err(MemoryStoreError::InvalidInput("hot topic manifest request"))
    ));
    assert!(matches!(
        store.build_hot_topic_manifest(&manifest_request(
            request_scope,
            ClaimApplicability::default(),
            200,
            25 * 1024 + 1,
        )),
        Err(MemoryStoreError::InvalidInput("hot topic manifest request"))
    ));
}
