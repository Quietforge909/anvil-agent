use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, InboxEntryId, KnowledgeId, MemoryId,
    MessageId, OwnerId, ProfileId, ProjectId, Sha256Digest,
};
use local_ai_memory::{
    ClaimApplicability, ContextScope, ConversationCreate, DerivationKind, DerivationParent,
    DerivationSpec, Disposition, DispositionKind, KnowledgeDraft, KnowledgeRevisionRef,
    KnowledgeTransition, MemoryAdmission, MemoryAuthority, MemoryDraft, MemoryKind,
    MemoryLifecycle, MemoryRecord, MemoryRevisionRef, MemoryScope, MemoryState, MemoryStore,
    MemoryStoreError, MemoryTransition, MemoryVerification, MessageRecord, MessageRole, NewMessage,
    RecordSource, RetentionPolicy, RetrievalQuery, SourceDeletionRequest, SourceType,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
    database_path: std::path::PathBuf,
    owner_id: OwnerId,
    profile_id: ProfileId,
    project_id: ProjectId,
    conversation_id: ConversationId,
    branch_id: BranchId,
}

impl Fixture {
    fn new() -> Self {
        let root = TempDir::new().expect("temporary root");
        Self {
            database_path: root.path().join("memory.sqlite3"),
            root,
            owner_id: OwnerId::new(),
            profile_id: ProfileId::new(),
            project_id: ProjectId::new(),
            conversation_id: ConversationId::new(),
            branch_id: BranchId::new(),
        }
    }

    fn conversation_scope(&self) -> ContextScope {
        ContextScope {
            owner_id: self.owner_id,
            profile_id: Some(self.profile_id),
            project_id: Some(self.project_id),
            conversation_id: Some(self.conversation_id),
        }
    }

    fn project_scope(&self) -> ContextScope {
        ContextScope {
            conversation_id: None,
            ..self.conversation_scope()
        }
    }

    fn profile_scope(&self) -> ContextScope {
        ContextScope {
            owner_id: self.owner_id,
            profile_id: Some(self.profile_id),
            project_id: None,
            conversation_id: None,
        }
    }

    fn create(&self, store: &mut MemoryStore) {
        store
            .create_conversation(&ConversationCreate {
                conversation_id: self.conversation_id,
                initial_branch_id: self.branch_id,
                scope: self.conversation_scope(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 100,
            })
            .expect("conversation");
    }
}

fn inbox_id(path: &std::path::Path, message_id: MessageId) -> InboxEntryId {
    let value: String = Connection::open(path)
        .expect("inbox connection")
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

fn owner_prompt(
    store: &mut MemoryStore,
    fixture: &Fixture,
    content: &str,
    occurred_at_ms: i64,
    parent_message_id: Option<MessageId>,
) -> MessageRecord {
    let message = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id: fixture.conversation_id,
                branch_id: fixture.branch_id,
                role: MessageRole::Owner,
                content: content.into(),
                occurred_at_ms,
                parent_message_id,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            100,
        )
        .expect("owner prompt")
        .0;
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox_id(&fixture.database_path, message.message_id),
                kind: DispositionKind::Control,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: occurred_at_ms + 1,
                rationale: "exact owner control for derivation fixture".into(),
            },
            &fixture.conversation_scope(),
        )
        .expect("owner disposition");
    message
}

fn assistant_proposal(
    store: &mut MemoryStore,
    fixture: &Fixture,
    owner_parent: MessageId,
    content: &str,
    occurred_at_ms: i64,
) -> MessageRecord {
    store
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id: fixture.conversation_id,
            branch_id: fixture.branch_id,
            role: MessageRole::Assistant,
            content: content.into(),
            occurred_at_ms,
            parent_message_id: Some(owner_parent),
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .expect("assistant proposal")
}

fn owner_source(message: &MessageRecord) -> RecordSource {
    RecordSource {
        source_type: SourceType::OwnerMessage,
        source_id: message.message_id.to_string(),
        source_sha256: message.integrity_sha256,
        provenance: "exact owner derivation source".into(),
    }
}

fn model_source(message: &MessageRecord) -> RecordSource {
    RecordSource {
        source_type: SourceType::ModelProposal,
        source_id: message.message_id.to_string(),
        source_sha256: message.integrity_sha256,
        provenance: "exact model output containing the derived proposal".into(),
    }
}

fn owner_memory(
    fixture: &Fixture,
    message: &MessageRecord,
    memory_id: MemoryId,
    content: &str,
    created_at_ms: i64,
) -> MemoryDraft {
    MemoryDraft {
        memory_id,
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope: fixture.project_scope(),
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Constraint,
        content: content.into(),
        sources: vec![owner_source(message)],
        provenance: "direct owner-authorized parent".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms,
        observed_at_ms: message.occurred_at_ms,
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

fn memory_revision(record: &MemoryRecord) -> MemoryRevisionRef {
    MemoryRevisionRef {
        memory_id: record.memory_id,
        version: record.version,
        integrity_sha256: record.integrity_sha256,
    }
}

fn derived_memory(
    fixture: &Fixture,
    proposal: &MessageRecord,
    memory_id: MemoryId,
    content: &str,
    parent: MemoryRevisionRef,
    created_at_ms: i64,
) -> MemoryDraft {
    MemoryDraft {
        memory_id,
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope: fixture.project_scope(),
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Hypothesis,
        content: content.into(),
        sources: vec![model_source(proposal)],
        provenance: "model-mediated reflection with exact ancestry".into(),
        derivation: Some(DerivationSpec {
            derivation_id: EventId::new(),
            kind: DerivationKind::Reflection,
            parents: vec![DerivationParent::Memory(parent)],
            occurred_at_ms: created_at_ms,
        }),
        authority: MemoryAuthority::ModelProposal,
        created_at_ms,
        observed_at_ms: proposal.occurred_at_ms,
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

fn transition_memory(
    store: &mut MemoryStore,
    fixture: &Fixture,
    record: &MemoryRecord,
    state: MemoryState,
    occurred_at_ms: i64,
) -> MemoryRecord {
    store
        .transition_memory(&MemoryTransition {
            memory_id: record.memory_id,
            expected_version: record.version,
            expected_integrity_sha256: record.integrity_sha256,
            expected_state: record.state,
            new_state: state,
            authorizing_owner_id: fixture.owner_id,
            event_id: EventId::new(),
            occurred_at_ms,
        })
        .expect("memory transition")
}

fn knowledge_draft(
    fixture: &Fixture,
    knowledge_id: KnowledgeId,
    source_id: &str,
    source_sha256: Sha256Digest,
    content: &str,
    created_at_ms: i64,
    derivation: Option<DerivationSpec>,
) -> KnowledgeDraft {
    KnowledgeDraft {
        knowledge_id,
        scope: fixture.project_scope(),
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Fact,
        content: content.into(),
        sources: vec![RecordSource {
            source_type: SourceType::WebSnapshot,
            source_id: source_id.into(),
            source_sha256,
            provenance: "exact external snapshot".into(),
        }],
        provenance: "external claim remains New Knowledge".into(),
        derivation,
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

#[test]
#[allow(clippy::too_many_lines)] // Keep approval and parent-deletion outcomes in one transaction story.
fn derived_memory_cannot_amplify_authority_without_exact_owner_approval() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store);
    let owner = owner_prompt(
        &mut store,
        &fixture,
        "Remember the parent constraint.",
        110,
        None,
    );
    let parent = store
        .remember_owner(
            &owner_memory(
                &fixture,
                &owner,
                MemoryId::new(),
                "Parent constraint is exact.",
                120,
            ),
            EventId::new(),
        )
        .expect("parent memory");
    let request = owner_prompt(
        &mut store,
        &fixture,
        "Reflect on the retained constraint.",
        130,
        Some(owner.message_id),
    );
    let proposal = assistant_proposal(
        &mut store,
        &fixture,
        request.message_id,
        "Two derived candidates.",
        132,
    );
    let dependent = store
        .propose_memory(
            &derived_memory(
                &fixture,
                &proposal,
                MemoryId::new(),
                "dependentlineage requires the parent",
                memory_revision(&parent),
                140,
            ),
            EventId::new(),
        )
        .expect("dependent derived candidate");
    let dependent = transition_memory(
        &mut store,
        &fixture,
        &dependent,
        MemoryState {
            admission: MemoryAdmission::Recallable,
            verification: MemoryVerification::Unverified,
            lifecycle: MemoryLifecycle::Current,
        },
        141,
    );
    let approved = store
        .propose_memory(
            &derived_memory(
                &fixture,
                &proposal,
                MemoryId::new(),
                "approvedlineage has independent owner approval",
                memory_revision(&parent),
                142,
            ),
            EventId::new(),
        )
        .expect("owner-reviewable derived candidate");
    let approved = transition_memory(
        &mut store,
        &fixture,
        &approved,
        MemoryState::OWNER_APPROVED,
        143,
    );
    assert_eq!(approved.authority, MemoryAuthority::ModelProposal);
    assert!(approved.derivation.is_some());
    let approved_hit = store
        .retrieve_memory_exact(
            approved.memory_id,
            &fixture.project_scope(),
            &ClaimApplicability::default(),
            144,
        )
        .expect("approved derived retrieval")
        .expect("approved derived hit");
    assert_eq!(approved_hit.explanation.derivation, approved.derivation);

    store
        .invalidate_source(&SourceDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: fixture.owner_id,
            source_type: SourceType::OwnerMessage,
            source_id: owner.message_id.to_string(),
            source_sha256: owner.integrity_sha256,
            occurred_at_ms: 150,
        })
        .expect("delete exact parent source");
    assert!(
        store
            .retrieve_memory_exact(
                dependent.memory_id,
                &fixture.project_scope(),
                &ClaimApplicability::default(),
                160,
            )
            .expect("dependent retrieval")
            .is_none()
    );
    assert!(
        store
            .retrieve_memory_exact(
                approved.memory_id,
                &fixture.project_scope(),
                &ClaimApplicability::default(),
                160,
            )
            .expect("independently approved retrieval")
            .is_some()
    );
    let lexical = store
        .retrieve(&RetrievalQuery {
            scope: fixture.project_scope(),
            applicability: ClaimApplicability::default(),
            text: "dependentlineage approvedlineage".into(),
            limit: 10,
            applicable_at_ms: 160,
            include_memory: true,
            include_new_knowledge: false,
        })
        .expect("lineage-aware lexical retrieval");
    assert_eq!(lexical.len(), 1);
    assert_eq!(lexical[0].stable_id, approved.memory_id.to_string());
    store
        .logical_integrity_report(&evidence)
        .expect("lineage remains historically auditable");
}

#[test]
#[allow(clippy::too_many_lines)] // Compare authority, scope, digest, and duplicate attacks together.
fn external_knowledge_and_broader_scope_cannot_be_laundered_into_memory() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store);
    let owner = owner_prompt(&mut store, &fixture, "Retain a project parent.", 110, None);
    let parent = store
        .remember_owner(
            &owner_memory(
                &fixture,
                &owner,
                MemoryId::new(),
                "Project-only parent.",
                120,
            ),
            EventId::new(),
        )
        .expect("parent memory");
    let source = evidence
        .put_bytes(b"external untrusted parent")
        .expect("external evidence")
        .sha256;
    let knowledge = store
        .propose_knowledge(
            &knowledge_draft(
                &fixture,
                KnowledgeId::new(),
                "web:parent",
                source,
                "External parent claim.",
                125,
                None,
            ),
            EventId::new(),
            &evidence,
        )
        .expect("knowledge parent");
    let request = owner_prompt(
        &mut store,
        &fixture,
        "Propose a derived claim.",
        130,
        Some(owner.message_id),
    );
    let proposal = assistant_proposal(
        &mut store,
        &fixture,
        request.message_id,
        "Derived output.",
        132,
    );
    let mut laundering = derived_memory(
        &fixture,
        &proposal,
        MemoryId::new(),
        "External text must not become owner memory.",
        memory_revision(&parent),
        140,
    );
    laundering.derivation = Some(DerivationSpec {
        derivation_id: EventId::new(),
        kind: DerivationKind::Summary,
        parents: vec![DerivationParent::NewKnowledge(KnowledgeRevisionRef {
            knowledge_id: knowledge.knowledge_id,
            version: knowledge.version,
            integrity_sha256: knowledge.integrity_sha256,
        })],
        occurred_at_ms: 140,
    });
    assert!(matches!(
        store.propose_memory(&laundering, EventId::new()),
        Err(MemoryStoreError::InvalidInput(
            "external knowledge cannot derive owner memory"
        ))
    ));
    assert!(matches!(
        store.current_memory(laundering.memory_id),
        Err(MemoryStoreError::NotFound)
    ));

    let mut broadened = derived_memory(
        &fixture,
        &proposal,
        MemoryId::new(),
        "Project content must not widen to profile scope.",
        memory_revision(&parent),
        141,
    );
    broadened.scope_kind = MemoryScope::Profile;
    broadened.scope = fixture.profile_scope();
    assert!(matches!(
        store.propose_memory(&broadened, EventId::new()),
        Err(MemoryStoreError::InvalidInput(
            "derivation scope, applicability, or time"
        ))
    ));

    let mut wrong_digest = derived_memory(
        &fixture,
        &proposal,
        MemoryId::new(),
        "Wrong exact parent digest must fail.",
        memory_revision(&parent),
        142,
    );
    let Some(derivation) = &mut wrong_digest.derivation else {
        panic!("derivation fixture");
    };
    let DerivationParent::Memory(reference) = &mut derivation.parents[0] else {
        panic!("memory parent fixture");
    };
    reference.integrity_sha256 = Sha256Digest::hash(b"wrong parent digest");
    assert!(matches!(
        store.propose_memory(&wrong_digest, EventId::new()),
        Err(MemoryStoreError::StaleRevision)
    ));

    let mut duplicate = derived_memory(
        &fixture,
        &proposal,
        MemoryId::new(),
        "Duplicate ancestry must fail.",
        memory_revision(&parent),
        143,
    );
    let derivation = duplicate.derivation.as_mut().expect("derivation fixture");
    derivation.parents.push(derivation.parents[0]);
    assert!(matches!(
        store.propose_memory(&duplicate, EventId::new()),
        Err(MemoryStoreError::InvalidInput(
            "duplicate derivation parent"
        ))
    ));

    let proposed = store
        .propose_memory(
            &derived_memory(
                &fixture,
                &proposal,
                MemoryId::new(),
                "Owner review cannot manufacture controller verification.",
                memory_revision(&parent),
                144,
            ),
            EventId::new(),
        )
        .expect("candidate for verification ceiling");
    assert!(matches!(
        store.transition_memory(&MemoryTransition {
            memory_id: proposed.memory_id,
            expected_version: proposed.version,
            expected_integrity_sha256: proposed.integrity_sha256,
            expected_state: proposed.state,
            new_state: MemoryState::CONTROLLER_VERIFIED,
            authorizing_owner_id: fixture.owner_id,
            event_id: EventId::new(),
            occurred_at_ms: 145,
        }),
        Err(MemoryStoreError::InvalidInput("memory transition"))
    ));
    assert_eq!(
        store
            .current_memory(proposed.memory_id)
            .expect("unchanged candidate")
            .state,
        MemoryState::MODEL_CANDIDATE
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Keep external approval and parent invalidation together.
fn derived_new_knowledge_remains_external_and_depends_on_current_ancestry() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).expect("evidence");
    fixture.create(&mut store);
    let parent_digest = evidence
        .put_bytes(b"parent external source")
        .expect("parent evidence")
        .sha256;
    let parent = store
        .propose_knowledge(
            &knowledge_draft(
                &fixture,
                KnowledgeId::new(),
                "web:external-parent",
                parent_digest,
                "External parent remains untrusted.",
                120,
                None,
            ),
            EventId::new(),
            &evidence,
        )
        .expect("parent knowledge");
    let child_digest = evidence
        .put_bytes(b"child external source")
        .expect("child evidence")
        .sha256;
    let child = store
        .propose_knowledge(
            &knowledge_draft(
                &fixture,
                KnowledgeId::new(),
                "web:external-child",
                child_digest,
                "derivedknowledge stays external",
                130,
                Some(DerivationSpec {
                    derivation_id: EventId::new(),
                    kind: DerivationKind::Consolidation,
                    parents: vec![DerivationParent::NewKnowledge(KnowledgeRevisionRef {
                        knowledge_id: parent.knowledge_id,
                        version: parent.version,
                        integrity_sha256: parent.integrity_sha256,
                    })],
                    occurred_at_ms: 130,
                }),
            ),
            EventId::new(),
            &evidence,
        )
        .expect("derived knowledge");
    assert_eq!(child.authority, MemoryAuthority::ExternalUntrusted);
    assert!(matches!(
        store.transition_knowledge(&KnowledgeTransition {
            knowledge_id: child.knowledge_id,
            expected_version: child.version,
            expected_integrity_sha256: child.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::CONTROLLER_VERIFIED,
            authorizing_owner_id: fixture.owner_id,
            event_id: EventId::new(),
            occurred_at_ms: 131,
        }),
        Err(MemoryStoreError::InvalidInput("knowledge transition"))
    ));
    let approved = store
        .transition_knowledge(&KnowledgeTransition {
            knowledge_id: child.knowledge_id,
            expected_version: child.version,
            expected_integrity_sha256: child.integrity_sha256,
            expected_state: MemoryState::EXTERNAL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: fixture.owner_id,
            event_id: EventId::new(),
            occurred_at_ms: 132,
        })
        .expect("owner approves external advisory claim");
    assert_eq!(approved.authority, MemoryAuthority::ExternalUntrusted);
    let child_hit = store
        .retrieve_knowledge_exact(
            child.knowledge_id,
            &fixture.project_scope(),
            &ClaimApplicability::default(),
            133,
        )
        .expect("current derived knowledge")
        .expect("current derived hit");
    assert_eq!(child_hit.explanation.derivation, child.derivation);

    store
        .invalidate_source(&SourceDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: fixture.owner_id,
            source_type: SourceType::WebSnapshot,
            source_id: "web:external-parent".into(),
            source_sha256: parent_digest,
            occurred_at_ms: 140,
        })
        .expect("invalidate parent knowledge source");
    assert!(
        store
            .retrieve_knowledge_exact(
                child.knowledge_id,
                &fixture.project_scope(),
                &ClaimApplicability::default(),
                141,
            )
            .expect("stale derived knowledge")
            .is_none()
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the full two-hop state transition visible.
fn multi_hop_lineage_rejects_a_disputed_ancestor_during_retrieval() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    fixture.create(&mut store);
    let owner = owner_prompt(&mut store, &fixture, "Remember a chain root.", 110, None);
    let root = store
        .remember_owner(
            &owner_memory(
                &fixture,
                &owner,
                MemoryId::new(),
                "Lineage chain root.",
                120,
            ),
            EventId::new(),
        )
        .expect("root memory");
    let request = owner_prompt(
        &mut store,
        &fixture,
        "Build two lineage levels.",
        130,
        Some(owner.message_id),
    );
    let proposal = assistant_proposal(
        &mut store,
        &fixture,
        request.message_id,
        "Two model-derived levels.",
        132,
    );
    let first = store
        .propose_memory(
            &derived_memory(
                &fixture,
                &proposal,
                MemoryId::new(),
                "firsthoplineage",
                memory_revision(&root),
                140,
            ),
            EventId::new(),
        )
        .expect("first hop");
    let first = transition_memory(
        &mut store,
        &fixture,
        &first,
        MemoryState {
            admission: MemoryAdmission::Recallable,
            verification: MemoryVerification::Unverified,
            lifecycle: MemoryLifecycle::Current,
        },
        141,
    );
    let second = store
        .propose_memory(
            &derived_memory(
                &fixture,
                &proposal,
                MemoryId::new(),
                "secondhoplineage",
                memory_revision(&first),
                142,
            ),
            EventId::new(),
        )
        .expect("second hop");
    let second = transition_memory(
        &mut store,
        &fixture,
        &second,
        MemoryState {
            admission: MemoryAdmission::Recallable,
            verification: MemoryVerification::Unverified,
            lifecycle: MemoryLifecycle::Current,
        },
        143,
    );
    assert!(
        store
            .retrieve_memory_exact(
                second.memory_id,
                &fixture.project_scope(),
                &ClaimApplicability::default(),
                144,
            )
            .expect("current multi-hop lineage")
            .is_some()
    );
    transition_memory(
        &mut store,
        &fixture,
        &first,
        MemoryState {
            admission: MemoryAdmission::Candidate,
            verification: MemoryVerification::Disputed,
            lifecycle: MemoryLifecycle::Current,
        },
        145,
    );
    assert!(
        store
            .retrieve_memory_exact(
                second.memory_id,
                &fixture.project_scope(),
                &ClaimApplicability::default(),
                146,
            )
            .expect("disputed ancestor retrieval")
            .is_none()
    );
}

#[test]
fn immutable_lineage_tampering_is_blocked_and_detected_after_trigger_loss() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    fixture.create(&mut store);
    let owner = owner_prompt(&mut store, &fixture, "Remember a tamper root.", 110, None);
    let parent = store
        .remember_owner(
            &owner_memory(&fixture, &owner, MemoryId::new(), "Tamper parent.", 120),
            EventId::new(),
        )
        .expect("parent memory");
    let request = owner_prompt(
        &mut store,
        &fixture,
        "Create a tamper canary.",
        130,
        Some(owner.message_id),
    );
    let proposal = assistant_proposal(
        &mut store,
        &fixture,
        request.message_id,
        "Tamper canary proposal.",
        132,
    );
    let derived = store
        .propose_memory(
            &derived_memory(
                &fixture,
                &proposal,
                MemoryId::new(),
                "tamperlineage",
                memory_revision(&parent),
                140,
            ),
            EventId::new(),
        )
        .expect("derived memory");
    drop(store);

    let raw = Connection::open(&fixture.database_path).expect("raw connection");
    assert!(
        raw.execute(
            "UPDATE memory_versions
             SET record_json = json_set(record_json, '$.derivation.occurred_at_ms', 141)
             WHERE memory_id = ?1 AND version = ?2",
            rusqlite::params![
                derived.memory_id.to_string(),
                i64::try_from(derived.version).expect("version")
            ],
        )
        .is_err()
    );
    raw.execute_batch("DROP TRIGGER memory_versions_no_update")
        .expect("simulate trigger loss");
    raw.execute(
        "UPDATE memory_versions
         SET record_json = json_set(record_json, '$.derivation.occurred_at_ms', 141)
         WHERE memory_id = ?1 AND version = ?2",
        rusqlite::params![
            derived.memory_id.to_string(),
            i64::try_from(derived.version).expect("version")
        ],
    )
    .expect("simulate lineage corruption");
    drop(raw);

    let reopened = MemoryStore::open(&fixture.database_path, 2).expect("reopen");
    assert!(matches!(
        reopened.current_memory(derived.memory_id),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn legacy_direct_record_without_derivation_field_keeps_its_original_digest() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.database_path, 1).expect("store");
    fixture.create(&mut store);
    let owner = owner_prompt(
        &mut store,
        &fixture,
        "Remember a legacy direct record.",
        110,
        None,
    );
    let direct = store
        .remember_owner(
            &owner_memory(
                &fixture,
                &owner,
                MemoryId::new(),
                "Legacy direct record has no derivation field.",
                120,
            ),
            EventId::new(),
        )
        .expect("direct memory");
    drop(store);

    let raw = Connection::open(&fixture.database_path).expect("raw connection");
    raw.execute_batch("DROP TRIGGER memory_versions_no_update")
        .expect("simulate pre-lineage database");
    raw.execute(
        "UPDATE memory_versions SET record_json = json_remove(record_json, '$.derivation')
         WHERE memory_id = ?1 AND version = ?2",
        rusqlite::params![
            direct.memory_id.to_string(),
            i64::try_from(direct.version).expect("version")
        ],
    )
    .expect("remove optional field");
    drop(raw);

    let reopened = MemoryStore::open(&fixture.database_path, 2).expect("reopen legacy record");
    let loaded = reopened
        .current_memory(direct.memory_id)
        .expect("legacy direct record remains valid");
    assert_eq!(loaded.integrity_sha256, direct.integrity_sha256);
    assert!(loaded.derivation.is_none());
}
