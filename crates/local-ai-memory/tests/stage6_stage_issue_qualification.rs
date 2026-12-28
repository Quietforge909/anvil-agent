use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, GoalId, InboxEntryId, MessageId, OwnerId,
    PlanId, PlanNodeId, ProfileId, ProjectId, Sha256Digest, StageIssueId, TaskId,
};
use local_ai_memory::{
    ContextScope, ConversationCreate, Disposition, DispositionKind, DurableGoalDraft,
    GoalPlanStart, MemoryStore, MessageRole, NewMessage, PlanNodeDefinition, PlanNodeKind,
    PlanRevisionDraft, StageIssueClassification, StageIssueDraft, StageIssueEffect,
    StageIssuePhase, StageIssueSourceKind, StageIssueTransition, StageIssueVerification,
};
use local_ai_store::EvidenceStore;
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tempfile::TempDir;

const BASE_MS: i64 = 1_790_611_200_000;

struct FixtureRoot {
    _temporary: Option<TempDir>,
    path: PathBuf,
}

impl FixtureRoot {
    fn open() -> Self {
        if let Some(path) = env::var_os("LOCAL_AI_STAGE_ISSUE_STRESS_ROOT") {
            let path = PathBuf::from(path);
            fs::create_dir_all(&path).expect("create retained stress root");
            return Self {
                _temporary: None,
                path,
            };
        }
        let temporary = TempDir::new().expect("stage issue fixture root");
        let path = temporary.path().to_path_buf();
        Self {
            _temporary: Some(temporary),
            path,
        }
    }
}

struct Fixture {
    root: FixtureRoot,
    database: PathBuf,
    evidence: EvidenceStore,
    task_id: TaskId,
    plan_id: PlanId,
    plan_integrity_sha256: Sha256Digest,
    node_id: PlanNodeId,
    workspace_state_sha256: Sha256Digest,
}

impl Fixture {
    #[allow(clippy::too_many_lines)]
    fn new() -> (Self, MemoryStore) {
        let root = FixtureRoot::open();
        let database = root.path.join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path.join("evidence")).expect("evidence store");
        let conversation_id = ConversationId::new();
        let branch_id = BranchId::new();
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(conversation_id),
        };
        let owner_id = scope.owner_id;
        let profile_id = scope.profile_id;
        let project_id = scope.project_id;
        let task_id = TaskId::new();
        let mut store = MemoryStore::open(&database, BASE_MS).expect("memory store");
        store
            .create_conversation(&ConversationCreate {
                conversation_id,
                initial_branch_id: branch_id,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: BASE_MS,
            })
            .expect("conversation");
        let source_message_id = MessageId::new();
        let (_, inbox, _) = store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: source_message_id,
                    conversation_id,
                    branch_id,
                    role: MessageRole::Owner,
                    content: "Stress the pull-based stage issue ledger.".into(),
                    occurred_at_ms: BASE_MS + 1,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                BASE_MS + 1,
            )
            .expect("owner message");
        let goal_id = GoalId::new();
        let plan_id = PlanId::new();
        let node_id = PlanNodeId::new();
        let disposition_id = DispositionId::new();
        let start = store
            .start_durable_goal(&GoalPlanStart {
                scope,
                disposition: Disposition {
                    disposition_id,
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind: DispositionKind::AmendActive,
                    goal_id: Some(goal_id),
                    plan_id: Some(plan_id),
                    plan_revision: Some(1),
                    occurred_at_ms: BASE_MS + 2,
                    rationale: "start stage issue stress qualification".into(),
                },
                goal: DurableGoalDraft {
                    goal_id,
                    owner_id,
                    profile_id,
                    project_id,
                    conversation_id,
                    task_id,
                    source_message_id,
                    immutable_objective: "Prove durable pull-based issue handling.".into(),
                    success_criteria: vec![
                        "Every lifecycle replays after restart without context injection.".into(),
                    ],
                    constraints: vec!["Append-only events and current-generation closure.".into()],
                    non_goals: vec!["Model inference.".into()],
                    created_at_ms: BASE_MS + 2,
                },
                plan: PlanRevisionDraft {
                    plan_id,
                    goal_id,
                    revision: 1,
                    previous_revision: None,
                    previous_integrity_sha256: None,
                    source_disposition_id: disposition_id,
                    reason: "one stage issue stress node".into(),
                    budgets: BTreeMap::from([("repairs".into(), 10_000_000)]),
                    nodes: vec![PlanNodeDefinition {
                        node_id,
                        parent_node_id: None,
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Exercise stage issue state transitions.".into(),
                        editable_scope: vec![".".into()],
                        expected_artifacts: Vec::new(),
                        verification_keys: vec!["stage-issue-integrity".into()],
                        capability_requirements: Vec::new(),
                        tool_focus: None,
                        resource_requirements: vec!["cpu".into()],
                        attempt_limit: 1,
                        completion_audit_required: true,
                    }],
                    created_at_ms: BASE_MS + 3,
                },
                event_id: EventId::new(),
            })
            .expect("durable goal");
        let workspace_state_sha256 = Sha256Digest::hash(b"stage-issue-workspace-r1");
        (
            Self {
                root,
                database,
                evidence,
                task_id,
                plan_id,
                plan_integrity_sha256: start.plan.integrity_sha256,
                node_id,
                workspace_state_sha256,
            },
            store,
        )
    }

    fn evidence(&self, label: &str, iteration: u64) -> Sha256Digest {
        self.evidence
            .put_bytes(format!("{label}:{iteration}").as_bytes())
            .expect("retain stress evidence")
            .sha256
    }

    fn draft(
        &self,
        issue_id: StageIssueId,
        fingerprint_sha256: Sha256Digest,
        evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> StageIssueDraft {
        StageIssueDraft {
            issue_id,
            fingerprint_sha256,
            task_id: self.task_id,
            plan_id: self.plan_id,
            plan_revision: 1,
            plan_integrity_sha256: self.plan_integrity_sha256,
            node_id: self.node_id,
            node_attempt_count: 1,
            workspace_revision: "stress-workspace-r1".into(),
            workspace_state_sha256: self.workspace_state_sha256,
            source_kind: StageIssueSourceKind::ControllerRejection,
            action_attempt_id: None,
            model_turn_id: None,
            call_id: Some(MessageId::new()),
            tool: "plan.update".into(),
            error_code: Some("stress_rejection".into()),
            summary: "controller retained a synthetic stress rejection".into(),
            file_path: None,
            initial_evidence_sha256: evidence_sha256,
            occurred_at_ms,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn transition(
        &self,
        expected_event_count: u64,
        phase: StageIssuePhase,
        verification: StageIssueVerification,
        classification: StageIssueClassification,
        effect: StageIssueEffect,
        evidence_sha256: Sha256Digest,
        note: &str,
        occurred_at_ms: i64,
    ) -> StageIssueTransition {
        StageIssueTransition {
            expected_event_count,
            phase,
            verification,
            classification,
            effect,
            plan_id: self.plan_id,
            plan_revision: 1,
            plan_integrity_sha256: self.plan_integrity_sha256,
            workspace_revision: "stress-workspace-r1".into(),
            workspace_state_sha256: self.workspace_state_sha256,
            evidence_sha256,
            note: note.into(),
            occurred_at_ms,
        }
    }
}

fn configured_duration() -> Duration {
    let seconds = env::var("LOCAL_AI_STAGE_ISSUE_STRESS_SECONDS")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(2);
    Duration::from_secs(seconds.max(1))
}

#[test]
#[allow(clippy::too_many_lines)]
fn file_linked_problems_deduplicate_open_reports_and_preserve_fixed_history_after_restart() {
    let (fixture, mut store) = Fixture::new();
    let mut report = fixture.draft(
        StageIssueId::new(),
        Sha256Digest::hash(b"auth.py:expiry"),
        fixture.evidence("reported defect", 1),
        BASE_MS + 100,
    );
    report.source_kind = StageIssueSourceKind::ImplementationFinding;
    report.file_path = Some("src/auth.py".into());
    report.summary = "Reset token does not expire".into();
    let recorded = store
        .record_stage_issue(&report, &fixture.evidence)
        .unwrap();
    assert!(recorded.created);
    assert_eq!(recorded.snapshot.head.phase, StageIssuePhase::Recorded);
    assert!(!recorded.snapshot.head.is_terminal());
    report.issue_id = StageIssueId::new();
    let duplicate = store
        .record_stage_issue(&report, &fixture.evidence)
        .unwrap();
    assert!(!duplicate.created);
    assert_eq!(duplicate.snapshot, recorded.snapshot);
    // Platform diagnostics stay in their original ledger, outside problems.
    let diagnostic = fixture.draft(
        StageIssueId::new(),
        Sha256Digest::hash(b"transport"),
        fixture.evidence("tool failure", 2),
        BASE_MS + 101,
    );
    store
        .record_stage_issue(&diagnostic, &fixture.evidence)
        .unwrap();
    let ledger = store
        .implementation_problems(fixture.task_id, &fixture.evidence)
        .unwrap();
    assert_eq!(ledger, vec![recorded.snapshot.clone()]);
    assert!(
        store
            .implementation_problems(TaskId::new(), &fixture.evidence)
            .unwrap()
            .is_empty()
    );
    let resolved = store
        .transition_stage_issue_batch(
            recorded.snapshot.issue.issue_id,
            &[
                fixture.transition(
                    1,
                    StageIssuePhase::AiVerified,
                    StageIssueVerification::True,
                    StageIssueClassification::Implementation,
                    StageIssueEffect::None,
                    fixture.evidence("model repair check", 3),
                    "Token expiry check passed",
                    BASE_MS + 102,
                ),
                fixture.transition(
                    2,
                    StageIssuePhase::FullyFixed,
                    StageIssueVerification::True,
                    StageIssueClassification::Implementation,
                    StageIssueEffect::None,
                    fixture.evidence("model repair check", 3),
                    "Token expiry check passed",
                    BASE_MS + 102,
                ),
            ],
            &fixture.evidence,
        )
        .unwrap();
    assert!(resolved.head.is_terminal());
    drop(store);
    let mut reopened = MemoryStore::open(&fixture.database, BASE_MS + 200).unwrap();
    assert_eq!(
        reopened
            .implementation_problems(fixture.task_id, &fixture.evidence)
            .unwrap(),
        vec![resolved]
    );
    // A recurrence after resolution is a new open record; the fixed record stays intact.
    report.issue_id = StageIssueId::new();
    report.occurred_at_ms = BASE_MS + 201;
    let recurrence = reopened
        .record_stage_issue(&report, &fixture.evidence)
        .unwrap();
    assert!(recurrence.created);
    let ledger = reopened
        .implementation_problems(fixture.task_id, &fixture.evidence)
        .unwrap();
    assert_eq!(ledger.len(), 2);
    assert_eq!(
        ledger
            .iter()
            .filter(|problem| !problem.head.is_terminal())
            .count(),
        1
    );
    assert_eq!(ledger[0].issue.file_path.as_deref(), Some("src/auth.py"));
}

#[test]
fn legacy_issue_bytes_omit_new_optional_file_path() {
    let (fixture, mut store) = Fixture::new();
    let draft = fixture.draft(
        StageIssueId::new(),
        Sha256Digest::hash(b"legacy issue"),
        fixture.evidence("legacy", 1),
        BASE_MS + 100,
    );
    let serialized = serde_json::to_value(&draft).unwrap();
    assert!(serialized.get("file_path").is_none());
    let decoded: StageIssueDraft = serde_json::from_value(serialized.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), serialized);
    let record = store.record_stage_issue(&draft, &fixture.evidence).unwrap();
    assert!(
        serde_json::to_value(&record.snapshot.issue)
            .unwrap()
            .get("file_path")
            .is_none()
    );
    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 200).unwrap();
    assert_eq!(
        reopened
            .stage_issue(draft.issue_id, &fixture.evidence)
            .unwrap(),
        record.snapshot
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pull_based_stage_issue_ledger_survives_restart_replay_for_configured_duration() {
    let duration = configured_duration();
    let (fixture, mut store) = Fixture::new();
    let started = Instant::now();
    let mut iteration = 0_u64;
    let mut created = 0_u64;
    let mut deduplicated = 0_u64;
    let mut dismissed = 0_u64;
    let mut fully_fixed = 0_u64;
    let mut last_report = Instant::now();

    while started.elapsed() < duration {
        iteration = iteration.saturating_add(1);
        let base_time = BASE_MS
            .saturating_add(100)
            .saturating_add(i64::try_from(iteration.saturating_mul(10)).unwrap_or(i64::MAX));
        let fingerprint = Sha256Digest::hash(format!("fingerprint:{iteration}").as_bytes());
        let initial_evidence = fixture.evidence("recorded", iteration);
        let draft = fixture.draft(
            StageIssueId::new(),
            fingerprint,
            initial_evidence,
            base_time,
        );
        let receipt = store
            .record_stage_issue(&draft, &fixture.evidence)
            .expect("record issue");
        assert!(receipt.created);
        created = created.saturating_add(1);

        let duplicate = store
            .record_stage_issue(
                &fixture.draft(
                    StageIssueId::new(),
                    fingerprint,
                    initial_evidence,
                    base_time,
                ),
                &fixture.evidence,
            )
            .expect("deduplicate open issue");
        assert!(!duplicate.created);
        assert_eq!(
            duplicate.snapshot.issue.issue_id,
            receipt.snapshot.issue.issue_id
        );
        deduplicated = deduplicated.saturating_add(1);

        let issue_id = receipt.snapshot.issue.issue_id;
        let verify_evidence = fixture.evidence("verified", iteration);
        if iteration.is_multiple_of(4) {
            let closed = store
                .transition_stage_issue(
                    issue_id,
                    &fixture.transition(
                        1,
                        StageIssuePhase::AiVerified,
                        StageIssueVerification::False,
                        StageIssueClassification::Unknown,
                        StageIssueEffect::None,
                        verify_evidence,
                        "retained evidence proves this signal is not a real issue",
                        base_time + 1,
                    ),
                    &fixture.evidence,
                )
                .expect("dismiss false signal");
            assert!(closed.head.is_terminal());
            dismissed = dismissed.saturating_add(1);
        } else {
            let verified = store
                .transition_stage_issue(
                    issue_id,
                    &fixture.transition(
                        1,
                        StageIssuePhase::AiVerified,
                        StageIssueVerification::True,
                        StageIssueClassification::Wiring,
                        StageIssueEffect::None,
                        verify_evidence,
                        "retained evidence confirms a wiring issue",
                        base_time + 1,
                    ),
                    &fixture.evidence,
                )
                .expect("verify issue");
            assert_eq!(verified.head.event_count, 2);
            let partial = store
                .transition_stage_issue(
                    issue_id,
                    &fixture.transition(
                        2,
                        StageIssuePhase::PartiallyFixed,
                        StageIssueVerification::True,
                        StageIssueClassification::Wiring,
                        StageIssueEffect::None,
                        fixture.evidence("partial", iteration),
                        "one deterministic repair check passed",
                        base_time + 2,
                    ),
                    &fixture.evidence,
                )
                .expect("record partial repair");
            assert!(!partial.head.is_terminal());
            let fixed = store
                .transition_stage_issue(
                    issue_id,
                    &fixture.transition(
                        3,
                        StageIssuePhase::FullyFixed,
                        StageIssueVerification::True,
                        StageIssueClassification::Wiring,
                        StageIssueEffect::None,
                        fixture.evidence("fixed", iteration),
                        "current-generation verification passed",
                        base_time + 3,
                    ),
                    &fixture.evidence,
                )
                .expect("fully fix issue");
            assert!(fixed.head.is_terminal());
            fully_fixed = fully_fixed.saturating_add(1);
        }

        if iteration.is_multiple_of(32) {
            drop(store);
            store = MemoryStore::open(&fixture.database, base_time + 4).expect("restart store");
            let replayed = store
                .stage_issue(issue_id, &fixture.evidence)
                .expect("replay issue after restart");
            assert!(replayed.head.is_terminal());
        }
        if iteration.is_multiple_of(256) {
            let report = store
                .logical_integrity_report(&fixture.evidence)
                .expect("periodic logical integrity");
            assert_eq!(report.stage_issues, usize::try_from(created).unwrap());
            assert_eq!(report.stage_issue_heads, report.stage_issues);
        }
        if last_report.elapsed() >= Duration::from_secs(30) {
            eprintln!(
                "stage-issue-stress progress elapsed_s={} iterations={} created={} deduplicated={} dismissed={} fully_fixed={}",
                started.elapsed().as_secs(),
                iteration,
                created,
                deduplicated,
                dismissed,
                fully_fixed,
            );
            last_report = Instant::now();
        }
    }

    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("final logical integrity");
    let checkpoint = store.checkpoint().expect("passive WAL checkpoint");
    assert_eq!(report.stage_issues, usize::try_from(created).unwrap());
    assert_eq!(report.stage_issue_heads, report.stage_issues);
    assert!(report.stage_issue_events >= report.stage_issues.saturating_mul(2));
    assert_eq!(created, dismissed.saturating_add(fully_fixed));
    assert_eq!(created, deduplicated);
    assert!(iteration > 0);
    eprintln!(
        "stage-issue-stress PASS root={} elapsed_ms={} iterations={} created={} events={} logical_state_sha256={} wal_log_frames={} wal_checkpointed_frames={}",
        fixture.root.path.display(),
        started.elapsed().as_millis(),
        iteration,
        created,
        report.stage_issue_events,
        report.logical_state_sha256,
        checkpoint.log_frames,
        checkpoint.checkpointed_frames,
    );
}

#[test]
fn stage_issue_database_is_private_and_schema_is_current() {
    let (fixture, store) = Fixture::new();
    let metadata = fs::metadata(&fixture.database).expect("database metadata");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(metadata.permissions().mode() & 0o077, 0);
    }
    assert!(Path::new(&fixture.database).is_file());
    let report = store.integrity_report().expect("SQLite integrity");
    assert_eq!(report.integrity_result, "ok");
    assert_eq!(report.foreign_key_violations, 0);
}

#[test]
fn assessed_repair_batch_is_atomic_and_survives_restart() {
    let (fixture, mut store) = Fixture::new();
    let draft = fixture.draft(
        StageIssueId::new(),
        Sha256Digest::hash(b"assessed repair"),
        fixture.evidence("failure", 1),
        BASE_MS + 10,
    );
    let original = store
        .record_stage_issue(&draft, &fixture.evidence)
        .unwrap()
        .snapshot;
    let verified = fixture.transition(
        original.head.event_count,
        StageIssuePhase::AiVerified,
        StageIssueVerification::True,
        StageIssueClassification::ModelBehavior,
        StageIssueEffect::None,
        fixture.evidence("assessment", 1),
        "Model assessed retained cause",
        BASE_MS + 11,
    );
    let resolved = fixture.transition(
        original.head.event_count + 1,
        StageIssuePhase::FullyFixed,
        StageIssueVerification::True,
        StageIssueClassification::ModelBehavior,
        StageIssueEffect::None,
        fixture.evidence("passed check", 1),
        "Passed relevant check",
        BASE_MS + 12,
    );
    let mut invalid = resolved.clone();
    invalid.note.clear();
    assert!(
        store
            .transition_stage_issue_batch(
                draft.issue_id,
                &[verified.clone(), invalid],
                &fixture.evidence
            )
            .is_err()
    );
    assert_eq!(
        store
            .stage_issue(draft.issue_id, &fixture.evidence)
            .unwrap(),
        original,
        "failed report cannot leave half a transition"
    );
    let mut stale = resolved.clone();
    stale.expected_event_count += 1;
    assert!(
        store
            .transition_stage_issue_batch(
                draft.issue_id,
                &[verified.clone(), stale],
                &fixture.evidence
            )
            .is_err()
    );
    assert_eq!(
        store
            .stage_issue(draft.issue_id, &fixture.evidence)
            .unwrap(),
        original,
        "second-event rejection rolls back first event"
    );
    let closed = store
        .transition_stage_issue_batch(draft.issue_id, &[verified, resolved], &fixture.evidence)
        .unwrap();
    assert!(closed.head.is_terminal());
    assert_eq!(closed.head.event_count, 3);
    drop(store);
    let store = MemoryStore::open(&fixture.database, BASE_MS + 20).unwrap();
    assert_eq!(
        store
            .stage_issue(draft.issue_id, &fixture.evidence)
            .unwrap(),
        closed
    );
}

#[test]
fn implementation_findings_deduplicate_and_replay_without_claiming_verification() {
    let (fixture, mut store) = Fixture::new();
    let evidence = fixture
        .evidence
        .put_bytes(b"model-reported defect with retained work-session reference")
        .unwrap();
    let mut draft = fixture.draft(
        StageIssueId::new(),
        Sha256Digest::hash(b"implementation finding identity"),
        evidence.sha256,
        BASE_MS + 30,
    );
    draft.source_kind = StageIssueSourceKind::ImplementationFinding;
    draft.tool = "stage.issue".into();
    draft.error_code = None;
    draft.summary = "Historical replay includes a lease before its acquisition.".into();
    let first = store.record_stage_issue(&draft, &fixture.evidence).unwrap();
    assert!(first.created);
    assert_eq!(
        first.snapshot.head.verification,
        StageIssueVerification::Unverified
    );
    assert_eq!(first.snapshot.head.effect, StageIssueEffect::Unknown);
    draft.issue_id = StageIssueId::new();
    draft.call_id = Some(MessageId::new());
    let repeated = store.record_stage_issue(&draft, &fixture.evidence).unwrap();
    assert!(!repeated.created);
    assert_eq!(first.snapshot, repeated.snapshot);
    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 31).unwrap();
    assert_eq!(
        reopened
            .stage_issue(first.snapshot.issue.issue_id, &fixture.evidence)
            .unwrap(),
        first.snapshot
    );
    reopened
        .logical_integrity_report(&fixture.evidence)
        .unwrap();
}

#[test]
fn implementation_source_migration_preserves_historical_issue_records_and_events() {
    let (fixture, mut store) = Fixture::new();
    let evidence = fixture
        .evidence
        .put_bytes(b"historical rejected plan call")
        .unwrap();
    let draft = fixture.draft(
        StageIssueId::new(),
        Sha256Digest::hash(b"legacy issue"),
        evidence.sha256,
        BASE_MS + 30,
    );
    let before = store
        .record_stage_issue(&draft, &fixture.evidence)
        .unwrap()
        .snapshot;
    drop(store);
    let raw = rusqlite::Connection::open(&fixture.database).unwrap();
    worker_schema::restore_v27_worker_events(&raw);
    raw.execute_batch(
        "DELETE FROM schema_migrations WHERE version >= 27; PRAGMA user_version = 26;",
    )
    .unwrap();
    drop(raw);
    let mut reopened = MemoryStore::open(&fixture.database, BASE_MS + 31).unwrap();
    assert_eq!(
        reopened
            .stage_issue(draft.issue_id, &fixture.evidence)
            .unwrap(),
        before
    );
    reopened
        .logical_integrity_report(&fixture.evidence)
        .unwrap();
    let mut implementation = draft;
    implementation.issue_id = StageIssueId::new();
    implementation.fingerprint_sha256 = Sha256Digest::hash(b"new implementation report");
    implementation.source_kind = StageIssueSourceKind::ImplementationFinding;
    implementation.tool = "stage.issue".into();
    reopened
        .record_stage_issue(&implementation, &fixture.evidence)
        .unwrap();
    reopened
        .logical_integrity_report(&fixture.evidence)
        .unwrap();
    let raw = rusqlite::Connection::open(&fixture.database).unwrap();
    assert!(
        raw.execute("DELETE FROM stage_issues", []).is_err(),
        "historical immutable-record protection survives migration"
    );
    assert_eq!(
        raw.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap(),
        0
    );
}

#[path="support/worker_schema.rs"] mod worker_schema;
