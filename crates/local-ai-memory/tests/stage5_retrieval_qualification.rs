use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, InboxEntryId, MemoryId, MessageId, OwnerId,
    ProfileId, ProjectId, Sha256Digest, TaskId,
};
use local_ai_memory::{
    ClaimApplicability, ContextScope, ConversationCreate, Disposition, DispositionKind,
    MemoryAuthority, MemoryDraft, MemoryKind, MemoryRevisionRef, MemoryScope, MemoryStore,
    MemoryStoreError, MessageRole, NewMessage, RecordSource, RetentionPolicy,
    RetrievalAuditRequest, RetrievalFusionPolicy, RetrievalQuery, SourceDeletionRequest,
    SourceType,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use serde_json::json;
use std::time::Instant;
use tempfile::TempDir;

const DISTRACTOR_COUNT: usize = 512;
const TARGET_COUNT: usize = 64;

struct RetrievalFixture {
    root: TempDir,
    store: MemoryStore,
    evidence: EvidenceStore,
    scope: ContextScope,
    branch: BranchId,
    source_message_id: MessageId,
    source: RecordSource,
}

impl RetrievalFixture {
    fn new() -> Self {
        let root = TempDir::new().expect("temporary retrieval root");
        let mut store = MemoryStore::open(root.path().join("memory.sqlite3"), 1).expect("store");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(ConversationId::new()),
        };
        let branch = BranchId::new();
        store
            .create_conversation(&ConversationCreate {
                conversation_id: scope.conversation_id.expect("conversation"),
                initial_branch_id: branch,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 100,
            })
            .expect("conversation");
        let message = admit_owner_source(
            &mut store,
            &scope,
            branch,
            "Remember the retrieval qualification corpus.",
            110,
        );
        let source = RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: message.message_id.to_string(),
            source_sha256: message.integrity_sha256,
            provenance: "exact retained corpus authorization".into(),
        };
        Self {
            root,
            store,
            evidence,
            scope,
            branch,
            source_message_id: message.message_id,
            source,
        }
    }

    fn project_scope(&self) -> ContextScope {
        ContextScope {
            conversation_id: None,
            ..self.scope.clone()
        }
    }

    fn remember(&mut self, content: String, observed_at_ms: i64) -> MemoryId {
        let memory_id = MemoryId::new();
        let draft = memory_draft(
            memory_id,
            self.project_scope(),
            self.source.clone(),
            content,
            observed_at_ms,
        );
        self.store
            .remember_owner(&draft, EventId::new())
            .expect("corpus memory");
        memory_id
    }
}

#[test]
#[allow(clippy::too_many_lines)] // Keep all qualifier leak and pre-ranking checks together.
fn task_branch_and_workspace_revision_filter_before_retrieval() {
    let mut fixture = RetrievalFixture::new();
    let forked_branch = BranchId::new();
    fixture
        .store
        .fork_branch(
            fixture.scope.conversation_id.expect("conversation"),
            forked_branch,
            fixture.branch,
            fixture.source_message_id,
            130,
        )
        .expect("fork branch");

    let memory_id = MemoryId::new();
    let mut branch_bound = memory_draft(
        memory_id,
        fixture.project_scope(),
        fixture.source.clone(),
        "branchrevisionbeacon exact project state".into(),
        140,
    );
    branch_bound.applicability = ClaimApplicability {
        task_id: None,
        branch_id: Some(fixture.branch),
        workspace_revision: Some("revision-one".into()),
    };
    fixture
        .store
        .remember_owner(&branch_bound, EventId::new())
        .expect("branch-bound memory");

    let mut correct = lexical_query(fixture.project_scope(), "branchrevisionbeacon".into(), 10);
    correct.applicability = branch_bound.applicability.clone();
    let hits = fixture.store.retrieve(&correct).expect("correct retrieval");
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].explanation.matched_applicability,
        branch_bound.applicability
    );
    assert!(
        fixture
            .store
            .retrieve_memory_exact(
                memory_id,
                &correct.scope,
                &correct.applicability,
                correct.applicable_at_ms,
            )
            .expect("exact branch-bound retrieval")
            .is_some()
    );

    let mut wrong_branch = correct.clone();
    wrong_branch.applicability.branch_id = Some(forked_branch);
    assert!(
        fixture
            .store
            .retrieve(&wrong_branch)
            .expect("wrong branch")
            .is_empty()
    );
    assert!(
        fixture
            .store
            .retrieve_memory_exact(
                memory_id,
                &wrong_branch.scope,
                &wrong_branch.applicability,
                wrong_branch.applicable_at_ms,
            )
            .expect("wrong exact branch")
            .is_none()
    );

    let mut wrong_revision = correct.clone();
    wrong_revision.applicability.workspace_revision = Some("revision-two".into());
    assert!(
        fixture
            .store
            .retrieve(&wrong_revision)
            .expect("wrong revision")
            .is_empty()
    );

    let task_id = TaskId::new();
    let task_memory_id = MemoryId::new();
    let mut task_bound = memory_draft(
        task_memory_id,
        fixture.scope.clone(),
        fixture.source.clone(),
        "taskrevisionbeacon exact active task state".into(),
        150,
    );
    task_bound.scope_kind = MemoryScope::Task;
    task_bound.applicability = ClaimApplicability {
        task_id: Some(task_id),
        branch_id: Some(fixture.branch),
        workspace_revision: Some("revision-one".into()),
    };
    fixture
        .store
        .remember_owner(&task_bound, EventId::new())
        .expect("task-bound memory");
    let mut task_query = lexical_query(fixture.scope.clone(), "taskrevisionbeacon".into(), 10);
    task_query.applicability = task_bound.applicability.clone();
    assert_eq!(
        fixture
            .store
            .retrieve(&task_query)
            .expect("exact task")
            .len(),
        1
    );
    task_query.applicability.task_id = Some(TaskId::new());
    assert!(
        fixture
            .store
            .retrieve(&task_query)
            .expect("wrong task")
            .is_empty()
    );

    let mut missing_task = task_bound.clone();
    missing_task.memory_id = MemoryId::new();
    missing_task.applicability.task_id = None;
    assert!(matches!(
        fixture.store.remember_owner(&missing_task, EventId::new()),
        Err(MemoryStoreError::InvalidInput("memory scope"))
    ));

    let mut wrong_source_branch = branch_bound;
    wrong_source_branch.memory_id = MemoryId::new();
    wrong_source_branch.applicability.branch_id = Some(forked_branch);
    assert!(matches!(
        fixture
            .store
            .remember_owner(&wrong_source_branch, EventId::new()),
        Err(MemoryStoreError::InvalidInput("source branch mismatch"))
    ));

    let database = fixture.root.path().join("memory.sqlite3");
    drop(fixture.store);
    Connection::open(&database)
        .expect("corruption connection")
        .execute_batch(&format!(
            "DROP TRIGGER memory_versions_no_update;
             UPDATE memory_versions SET record_json = '{{}}'
             WHERE memory_id = '{memory_id}';"
        ))
        .expect("corrupt only the branch-qualified record payload");
    let reopened = MemoryStore::open(&database, 2).expect("reopen filtered corpus");
    assert!(
        reopened
            .retrieve(&wrong_branch)
            .expect("wrong branch is filtered before corrupt record decoding")
            .is_empty()
    );
    assert!(reopened.retrieve(&correct).is_err());
}

fn admit_owner_source(
    store: &mut MemoryStore,
    scope: &ContextScope,
    branch: BranchId,
    content: &str,
    occurred_at_ms: i64,
) -> local_ai_memory::MessageRecord {
    let message = NewMessage {
        message_id: MessageId::new(),
        conversation_id: scope.conversation_id.expect("conversation scope"),
        branch_id: branch,
        role: MessageRole::Owner,
        content: content.into(),
        occurred_at_ms,
        parent_message_id: None,
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    let (record, inbox, _) = store
        .enqueue_owner_message(&message, InboxEntryId::new(), "America/Phoenix", 100)
        .expect("owner corpus source");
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
                rationale: "explicit corpus-memory authorization".into(),
            },
            scope,
        )
        .expect("source disposition");
    record
}

fn memory_draft(
    memory_id: MemoryId,
    scope: ContextScope,
    source: RecordSource,
    content: String,
    observed_at_ms: i64,
) -> MemoryDraft {
    MemoryDraft {
        memory_id,
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope,
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Fact,
        content,
        sources: vec![source],
        provenance: "deterministic lexical ground-truth corpus".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms: observed_at_ms,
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

fn lexical_query(scope: ContextScope, text: String, limit: u32) -> RetrievalQuery {
    RetrievalQuery {
        scope,
        applicability: ClaimApplicability::default(),
        text,
        limit,
        applicable_at_ms: 100_000,
        include_memory: true,
        include_new_knowledge: false,
    }
}

#[test]
fn search_projection_rebuild_restores_exact_logical_state_across_restart() {
    let mut fixture = RetrievalFixture::new();
    fixture.remember("rebuildbeacon canonical retained fact".into(), 200);
    let query = lexical_query(fixture.project_scope(), "rebuildbeacon".into(), 10);
    let expected_hits = fixture.store.retrieve(&query).expect("baseline retrieval");
    assert_eq!(expected_hits.len(), 1);
    let baseline = fixture
        .store
        .logical_integrity_report(&fixture.evidence)
        .expect("baseline integrity");
    let database = fixture.root.path().join("memory.sqlite3");
    let RetrievalFixture {
        root,
        store,
        evidence,
        ..
    } = fixture;
    drop(store);

    let corruption = Connection::open(&database).expect("corruption connection");
    assert_eq!(
        corruption
            .execute("DELETE FROM memory_fts", [])
            .expect("remove derived row"),
        1
    );
    drop(corruption);

    let mut reopened = MemoryStore::open(&database, 300).expect("reopen corrupt projection");
    assert!(matches!(
        reopened.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let repair = reopened
        .rebuild_search_projections(EventId::new(), 301)
        .expect("rebuild from canonical versions and heads");
    assert_eq!((repair.memory_rows, repair.knowledge_rows), (1, 0));
    assert_ne!(repair.memory_before_sha256, repair.memory_after_sha256);
    assert_ne!(repair.integrity_sha256, Sha256Digest::hash(&[]));
    assert_eq!(
        reopened
            .logical_integrity_report(&evidence)
            .expect("repaired integrity")
            .logical_state_sha256,
        baseline.logical_state_sha256
    );
    assert_eq!(
        reopened.retrieve(&query).expect("repaired retrieval"),
        expected_hits
    );
    let idempotent = reopened
        .rebuild_search_projections(EventId::new(), 302)
        .expect("idempotent clean rebuild");
    assert_eq!(
        idempotent.memory_before_sha256,
        idempotent.memory_after_sha256
    );
    assert_eq!(
        idempotent.knowledge_before_sha256,
        idempotent.knowledge_after_sha256
    );
    drop(reopened);

    let final_store = MemoryStore::open(&database, 400).expect("second restart");
    assert_eq!(
        final_store
            .logical_integrity_report(&evidence)
            .expect("restart integrity")
            .logical_state_sha256,
        baseline.logical_state_sha256
    );
    assert_eq!(
        final_store.retrieve(&query).expect("restart retrieval"),
        expected_hits
    );
    drop(root);
}

#[test]
fn fused_retrieval_retains_exact_non_content_audit_and_detects_tampering() {
    let mut fixture = RetrievalFixture::new();
    for index in 0..3 {
        fixture.remember(
            format!("alphaangle retained architecture fact {index}"),
            200 + index,
        );
        fixture.remember(
            format!("betaangle retained training fact {index}"),
            300 + index,
        );
    }
    let audit_id = EventId::new();
    let request = RetrievalAuditRequest {
        audit_id,
        occurred_at_ms: 500,
        queries: vec![
            lexical_query(
                fixture.project_scope(),
                "alphaangle query-text-must-not-persist".into(),
                3,
            ),
            lexical_query(fixture.project_scope(), "betaangle".into(), 3),
        ],
        fusion_policy: RetrievalFusionPolicy {
            maximum_hits: 4,
            maximum_per_exact_source_id: None,
        },
    };
    let retrieved = fixture
        .store
        .retrieve_fused_audited(&request)
        .expect("audited fusion");
    assert_eq!(retrieved.hits.len(), 4);
    assert_eq!(retrieved.audit.angles[0].candidate_count, 3);
    assert_eq!(retrieved.audit.angles[1].candidate_count, 3);
    assert_eq!(retrieved.audit.selections.len(), 4);
    assert_eq!(retrieved.audit.exclusions.len(), 2);
    assert!(
        retrieved
            .audit
            .selections
            .iter()
            .all(|selection| !selection.candidate.source_handles.is_empty())
    );
    assert_eq!(
        fixture
            .store
            .retrieval_audit(audit_id)
            .expect("load retained audit"),
        retrieved.audit
    );
    assert!(fixture.store.retrieve_fused_audited(&request).is_err());
    assert_eq!(
        fixture
            .store
            .logical_integrity_report(&fixture.evidence)
            .expect("audit logical integrity")
            .retrieval_audits,
        1
    );

    let database = fixture.root.path().join("memory.sqlite3");
    let inspection = Connection::open(&database).expect("audit inspection connection");
    let record_json: String = inspection
        .query_row(
            "SELECT record_json FROM retrieval_audits WHERE audit_id = ?1",
            [audit_id.to_string()],
            |row| row.get(0),
        )
        .expect("stored retrieval audit");
    assert!(!record_json.contains("query-text-must-not-persist"));
    drop(inspection);

    let restarted = MemoryStore::open(&database, 600).expect("audit restart");
    assert_eq!(
        restarted.retrieval_audit(audit_id).expect("restart audit"),
        retrieved.audit
    );
    drop(restarted);

    let corruption = Connection::open(&database).expect("audit corruption connection");
    corruption
        .execute_batch("DROP TRIGGER retrieval_audits_no_update")
        .expect("remove immutable trigger in deliberate corruption fixture");
    corruption
        .execute(
            "UPDATE retrieval_audits SET selected_count = selected_count - 1
             WHERE audit_id = ?1",
            [audit_id.to_string()],
        )
        .expect("corrupt audit projection");
    drop(corruption);
    assert!(matches!(
        fixture.store.retrieval_audit(audit_id),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert!(
        fixture
            .store
            .logical_integrity_report(&fixture.evidence)
            .is_err()
    );
}

#[test]
fn project_only_controller_memory_initializes_recall_controls_without_a_conversation() {
    let root = TempDir::new().expect("temporary project-only root");
    let mut store = MemoryStore::open(root.path().join("memory.sqlite3"), 1).expect("store");
    let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
    let receipt = evidence
        .put_bytes(b"projectonlybeacon retained project fact")
        .expect("content-addressed evidence");
    let scope = ContextScope {
        owner_id: OwnerId::new(),
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        conversation_id: None,
    };
    let applicability = ClaimApplicability {
        task_id: None,
        branch_id: None,
        workspace_revision: Some("project-revision-1".into()),
    };
    store
        .remember_controller_observation(
            &MemoryDraft {
                memory_id: MemoryId::new(),
                expected_prior: None,
                scope_kind: MemoryScope::Project,
                scope: scope.clone(),
                applicability: applicability.clone(),
                kind: MemoryKind::Fact,
                content: "projectonlybeacon retained project fact".into(),
                sources: vec![RecordSource {
                    source_type: SourceType::ControllerEvidence,
                    source_id: "project-file:README.md#L1-L1".into(),
                    source_sha256: receipt.sha256,
                    provenance: "exact read-only project span".into(),
                }],
                provenance: "controller-observed project evidence".into(),
                derivation: None,
                authority: MemoryAuthority::ControllerObserved,
                created_at_ms: 10,
                observed_at_ms: 10,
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
            &evidence,
        )
        .expect("project-only observation");

    assert!(
        store
            .memory_controls(scope.owner_id, None)
            .expect("owner controls")
            .recall_enabled
    );
    assert!(
        store
            .memory_controls(scope.owner_id, scope.profile_id)
            .expect("profile controls")
            .recall_enabled
    );
    let hits = store
        .retrieve(&RetrievalQuery {
            scope,
            applicability,
            text: "projectonlybeacon".into(),
            limit: 4,
            applicable_at_ms: 20,
            include_memory: true,
            include_new_knowledge: false,
        })
        .expect("project-only retrieval");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].content, "projectonlybeacon retained project fact");
}

fn percentile_micros(samples: &mut [u128], percentile: usize) -> u128 {
    samples.sort_unstable();
    let index = samples
        .len()
        .saturating_mul(percentile)
        .div_ceil(100)
        .saturating_sub(1)
        .min(samples.len().saturating_sub(1));
    samples[index]
}

#[test]
fn lexical_ground_truth_is_exact_scoped_deterministic_and_measured() {
    let mut fixture = RetrievalFixture::new();
    let write_started = Instant::now();
    for index in 0..DISTRACTOR_COUNT {
        fixture.remember(
            format!("generic distractor {index:04} subsystem metadata with unrelated vocabulary"),
            1_000 + i64::try_from(index).expect("distractor index"),
        );
    }
    let mut targets = Vec::with_capacity(TARGET_COUNT);
    for index in 0..TARGET_COUNT {
        let stable_id = fixture.remember(
            format!(
                "targetbeacon{index:03} symbol WidgetParser{index:03} depends on EvidenceStore{index:03}"
            ),
            2_000 + i64::try_from(index).expect("target index"),
        );
        targets.push(stable_id);
    }
    let write_millis = write_started.elapsed().as_millis();

    let mut latencies = Vec::with_capacity(TARGET_COUNT);
    for (index, expected) in targets.iter().enumerate() {
        let started = Instant::now();
        let hits = fixture
            .store
            .retrieve(&lexical_query(
                fixture.scope.clone(),
                format!("targetbeacon{index:03}"),
                5,
            ))
            .expect("ground-truth retrieval");
        latencies.push(started.elapsed().as_micros());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].stable_id, expected.to_string());
        assert_eq!(hits[0].explanation.sources, vec![fixture.source.clone()]);
    }
    let p50_micros = percentile_micros(&mut latencies.clone(), 50);
    let p95_micros = percentile_micros(&mut latencies, 95);
    assert!(p95_micros < 250_000, "lexical p95 exceeded 250 ms");
    println!(
        "{}",
        json!({
            "suite": "stage5_retrieval_quality",
            "records": DISTRACTOR_COUNT + TARGET_COUNT,
            "queries": TARGET_COUNT,
            "recall_at_1": 1.0,
            "precision_at_1": 1.0,
            "write_wall_ms": write_millis,
            "retrieval_p50_us": p50_micros,
            "retrieval_p95_us": p95_micros,
        })
    );
    fixture
        .store
        .logical_integrity_report(&fixture.evidence)
        .expect("corpus logical integrity");
}

#[test]
fn duplicates_stale_revisions_wrong_scope_and_query_syntax_fail_safe() {
    let mut fixture = RetrievalFixture::new();
    let duplicate_a = fixture.remember("duplicatebeacon exact shared fact".into(), 200);
    let duplicate_b = fixture.remember("duplicatebeacon exact shared fact".into(), 201);
    let first = fixture
        .store
        .retrieve(&lexical_query(
            fixture.scope.clone(),
            "duplicatebeacon".into(),
            10,
        ))
        .expect("duplicate retrieval");
    let second = fixture
        .store
        .retrieve(&lexical_query(
            fixture.scope.clone(),
            "duplicatebeacon".into(),
            10,
        ))
        .expect("repeat duplicate retrieval");
    assert_eq!(first, second);
    assert_eq!(first.len(), 2);
    assert!(
        first
            .iter()
            .any(|hit| hit.stable_id == duplicate_a.to_string())
    );
    assert!(
        first
            .iter()
            .any(|hit| hit.stable_id == duplicate_b.to_string())
    );

    correct_stale_revision(&mut fixture);
    let wrong_project = ContextScope {
        project_id: Some(ProjectId::new()),
        conversation_id: Some(ConversationId::new()),
        ..fixture.scope.clone()
    };
    assert!(
        fixture
            .store
            .retrieve(&lexical_query(wrong_project, "duplicatebeacon".into(), 10,))
            .expect("wrong-project retrieval")
            .is_empty()
    );
    let syntax_attempt = fixture
        .store
        .retrieve(&lexical_query(
            fixture.scope.clone(),
            "duplicatebeacon OR *".into(),
            10,
        ))
        .expect("controller-normalized query syntax");
    assert_eq!(
        syntax_attempt
            .iter()
            .map(|hit| hit.stable_id.as_str())
            .collect::<Vec<_>>(),
        first
            .iter()
            .map(|hit| hit.stable_id.as_str())
            .collect::<Vec<_>>()
    );
}

fn correct_stale_revision(fixture: &mut RetrievalFixture) {
    let stale_id = fixture.remember("oldrevisionbeacon obsolete symbol".into(), 210);
    let prior = fixture
        .store
        .current_memory(stale_id)
        .expect("prior revision");
    let correction_message = admit_owner_source(
        &mut fixture.store,
        &fixture.scope,
        fixture.branch,
        "Correct the stale corpus revision.",
        220,
    );
    let prior_ref = MemoryRevisionRef {
        memory_id: stale_id,
        version: prior.version,
        integrity_sha256: prior.integrity_sha256,
    };
    let mut correction = memory_draft(
        stale_id,
        fixture.project_scope(),
        RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: correction_message.message_id.to_string(),
            source_sha256: correction_message.integrity_sha256,
            provenance: "exact correction message".into(),
        },
        "newrevisionbeacon corrected symbol".into(),
        230,
    );
    correction.authority = MemoryAuthority::OwnerCorrection;
    correction.expected_prior = Some(prior_ref);
    correction.corrects = Some(prior_ref);
    fixture
        .store
        .remember_owner(&correction, EventId::new())
        .expect("owner correction");
    assert!(
        fixture
            .store
            .retrieve(&lexical_query(
                fixture.scope.clone(),
                "oldrevisionbeacon".into(),
                10,
            ))
            .expect("stale retrieval")
            .is_empty()
    );
    assert_eq!(
        fixture
            .store
            .retrieve(&lexical_query(
                fixture.scope.clone(),
                "newrevisionbeacon".into(),
                10,
            ))
            .expect("corrected retrieval")
            .len(),
        1
    );
}

fn controller_observation(
    scope: ContextScope,
    memory_id: MemoryId,
    digest: Sha256Digest,
    content: &str,
    observed_at_ms: i64,
) -> MemoryDraft {
    MemoryDraft {
        memory_id,
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope,
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Fact,
        content: content.into(),
        sources: vec![RecordSource {
            source_type: SourceType::ControllerEvidence,
            source_id: "file:src/lib.rs".into(),
            source_sha256: digest,
            provenance: "revision-bound authorized file observation".into(),
        }],
        provenance: "controller-observed project revision".into(),
        derivation: None,
        authority: MemoryAuthority::ControllerObserved,
        created_at_ms: observed_at_ms,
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

#[test]
fn exact_source_revision_invalidation_removes_only_affected_memory() {
    let mut fixture = RetrievalFixture::new();
    let revision_one = fixture
        .evidence
        .put_bytes(b"source file revision one")
        .expect("revision one evidence");
    let revision_two = fixture
        .evidence
        .put_bytes(b"source file revision two")
        .expect("revision two evidence");
    let project_scope = fixture.project_scope();
    let observation_one = controller_observation(
        project_scope.clone(),
        MemoryId::new(),
        revision_one.sha256,
        "revisiononebeacon old dependency edge",
        300,
    );
    let observation_two = controller_observation(
        project_scope,
        MemoryId::new(),
        revision_two.sha256,
        "revisiontwobeacon current dependency edge",
        301,
    );
    fixture
        .store
        .remember_controller_observation(&observation_one, EventId::new(), &fixture.evidence)
        .expect("revision one memory");
    fixture
        .store
        .remember_controller_observation(&observation_two, EventId::new(), &fixture.evidence)
        .expect("revision two memory");
    let deleted = fixture
        .store
        .invalidate_source(&SourceDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: fixture.scope.owner_id,
            source_type: SourceType::ControllerEvidence,
            source_id: "file:src/lib.rs".into(),
            source_sha256: revision_one.sha256,
            occurred_at_ms: 310,
        })
        .expect("exact revision invalidation");
    assert_eq!((deleted.memory_rewritten, deleted.memory_deleted), (0, 1));
    assert!(
        fixture
            .store
            .retrieve(&lexical_query(
                fixture.scope.clone(),
                "revisiononebeacon".into(),
                10,
            ))
            .expect("invalidated revision")
            .is_empty()
    );
    assert_eq!(
        fixture
            .store
            .retrieve(&lexical_query(
                fixture.scope.clone(),
                "revisiontwobeacon".into(),
                10,
            ))
            .expect("unaffected revision")
            .len(),
        1
    );
}

#[test]
fn missing_external_evidence_cannot_enter_new_knowledge() {
    let mut fixture = RetrievalFixture::new();
    let missing = local_ai_memory::KnowledgeDraft {
        knowledge_id: local_ai_core::KnowledgeId::new(),
        scope: fixture.project_scope(),
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Hypothesis,
        content: "missingevidencebeacon unverified external claim".into(),
        sources: vec![RecordSource {
            source_type: SourceType::WebSnapshot,
            source_id: "web:missing".into(),
            source_sha256: Sha256Digest::hash(b"bytes that were never retained"),
            provenance: "declared but missing source".into(),
        }],
        provenance: "must fail without content-addressed evidence".into(),
        derivation: None,
        created_at_ms: 400,
        observed_at_ms: 399,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    };
    assert!(
        fixture
            .store
            .propose_knowledge(&missing, EventId::new(), &fixture.evidence)
            .is_err()
    );
}
