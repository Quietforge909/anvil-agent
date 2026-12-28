use local_ai_core::{
    BranchId, CompletionAuditId, CompletionCandidateId, CompletionVerificationId, ConversationId,
    DispositionId, EventId, GoalId, InboxEntryId, MessageId, ModelTurnId, NotificationId, OwnerId,
    PlanId, PlanNodeId, ProfileId, ProjectId, Sha256Digest, TaskId, WorkerId, WorkerLeaseId,
};
use local_ai_memory::{
    CompletionAuditDisposition, CompletionAuditRequestDraft, CompletionAuditSettlement,
    CompletionCandidateDraft, CompletionVerificationDraft, ContextScope, ConversationCreate,
    Disposition, DispositionKind, DurableGoalDraft, GoalPlanStart, GoalPlanStartReceipt,
    MemoryStore, MemoryStoreError, MessageRole, ModelTurnDispatch, ModelTurnOutcome,
    ModelTurnPriority, ModelTurnRequestDraft, ModelTurnSettlement, ModelTurnSubmission, NewMessage,
    PlanAmendment, PlanNodeDefinition, PlanNodeKind, PlanNodeStatus, PlanNodeTransition,
    PlanRevisionDraft, PlanToolFocus, PlanVerificationEvidence, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use std::collections::BTreeMap;
use tempfile::TempDir;

struct Fixture {
    _root: TempDir,
    database: std::path::PathBuf,
    evidence: EvidenceStore,
    scope: ContextScope,
    branch_id: BranchId,
    task_id: TaskId,
}

impl Fixture {
    fn new() -> (Self, MemoryStore) {
        let root = TempDir::new().expect("temporary coordination root");
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let conversation_id = ConversationId::new();
        let branch_id = BranchId::new();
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
                initial_branch_id: branch_id,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 1_800_000_000_000,
            })
            .expect("conversation");
        (
            Self {
                _root: root,
                database,
                evidence,
                scope,
                branch_id,
                task_id: TaskId::new(),
            },
            store,
        )
    }

    #[allow(clippy::too_many_lines)] // The complete three-level fixture stays visible.
    fn request(&self, store: &mut MemoryStore, at_ms: i64) -> GoalPlanStart {
        let source_message_id = MessageId::new();
        let (_, inbox, _) = store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: source_message_id,
                    conversation_id: self.scope.conversation_id.expect("conversation"),
                    branch_id: self.branch_id,
                    role: MessageRole::Owner,
                    content: "Build a restart-safe qualification harness.".into(),
                    occurred_at_ms: at_ms,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                at_ms,
            )
            .expect("owner message");
        let goal_id = GoalId::new();
        let plan_id = PlanId::new();
        let disposition_id = DispositionId::new();
        let milestone = PlanNodeId::new();
        let inspect = PlanNodeId::new();
        let verify = PlanNodeId::new();
        GoalPlanStart {
            scope: self.scope.clone(),
            disposition: Disposition {
                disposition_id,
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::AmendActive,
                goal_id: Some(goal_id),
                plan_id: Some(plan_id),
                plan_revision: Some(1),
                occurred_at_ms: at_ms + 1,
                rationale: "owner request starts the active durable goal".into(),
            },
            goal: DurableGoalDraft {
                goal_id,
                owner_id: self.scope.owner_id,
                profile_id: self.scope.profile_id,
                project_id: self.scope.project_id,
                conversation_id: self.scope.conversation_id.expect("conversation"),
                task_id: self.task_id,
                source_message_id,
                immutable_objective: "Build a restart-safe qualification harness.".into(),
                success_criteria: vec!["The verifier passes with exact evidence.".into()],
                constraints: vec!["Do not write to the owner checkout.".into()],
                non_goals: vec!["Hosted inference is excluded.".into()],
                created_at_ms: at_ms + 1,
            },
            plan: PlanRevisionDraft {
                plan_id,
                goal_id,
                revision: 1,
                previous_revision: None,
                previous_integrity_sha256: None,
                source_disposition_id: disposition_id,
                reason: "Initial controller-qualified route.".into(),
                budgets: BTreeMap::from([("attempts".into(), 3), ("wall_seconds".into(), 600)]),
                nodes: vec![
                    PlanNodeDefinition {
                        node_id: milestone,
                        parent_node_id: None,
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Milestone,
                        objective: "Complete inspection and independent verification.".into(),
                        editable_scope: vec!["crates/local-ai-memory".into()],
                        expected_artifacts: Vec::new(),
                        verification_keys: vec!["plan-complete".into()],
                        capability_requirements: Vec::new(),
                        tool_focus: None,
                        resource_requirements: vec!["cpu".into()],
                        attempt_limit: 1,
                        completion_audit_required: true,
                    },
                    PlanNodeDefinition {
                        node_id: inspect,
                        parent_node_id: Some(milestone),
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Inspect the authorized project state.".into(),
                        editable_scope: vec!["crates/local-ai-memory".into()],
                        expected_artifacts: Vec::new(),
                        verification_keys: vec!["project-map-current".into()],
                        capability_requirements: vec!["filesystem.read".into()],
                        tool_focus: Some(PlanToolFocus {
                            preferred_tools: vec!["project.map".into(), "project.search".into()],
                            allow_additional_tool_requests: true,
                            reason: "Start with bounded revision-aware project inspection.".into(),
                        }),
                        resource_requirements: vec!["cpu".into()],
                        attempt_limit: 2,
                        completion_audit_required: true,
                    },
                    PlanNodeDefinition {
                        node_id: verify,
                        parent_node_id: Some(milestone),
                        dependencies: vec![inspect],
                        kind: PlanNodeKind::Step,
                        objective: "Run the independent verifier.".into(),
                        editable_scope: vec!["crates/local-ai-memory".into()],
                        expected_artifacts: vec!["evidence/verification.json".into()],
                        verification_keys: vec!["locked-offline-test".into()],
                        capability_requirements: vec!["command.isolated".into()],
                        tool_focus: None,
                        resource_requirements: vec!["cpu".into()],
                        attempt_limit: 3,
                        completion_audit_required: true,
                    },
                ],
                created_at_ms: at_ms + 2,
            },
            event_id: EventId::new(),
        }
    }

    fn amendment(
        &self,
        store: &mut MemoryStore,
        prior: &GoalPlanStartReceipt,
        at_ms: i64,
        material_change: bool,
    ) -> PlanAmendment {
        let source_message_id = MessageId::new();
        let (_, inbox, _) = store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: source_message_id,
                    conversation_id: self.scope.conversation_id.expect("conversation"),
                    branch_id: self.branch_id,
                    role: MessageRole::Owner,
                    content: "Revise the active plan after inspecting new evidence.".into(),
                    occurred_at_ms: at_ms,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                at_ms,
            )
            .expect("amendment owner message");
        let disposition_id = DispositionId::new();
        let mut nodes = prior.plan.nodes.clone();
        if material_change {
            nodes.push(PlanNodeDefinition {
                node_id: PlanNodeId::new(),
                parent_node_id: Some(nodes[0].node_id),
                dependencies: vec![nodes[2].node_id],
                kind: PlanNodeKind::Step,
                objective: "Package the verified evidence bundle.".into(),
                editable_scope: vec!["evidence".into()],
                expected_artifacts: vec!["evidence/bundle.json".into()],
                verification_keys: vec!["bundle-integrity".into()],
                capability_requirements: vec!["filesystem.create".into()],
                tool_focus: None,
                resource_requirements: vec!["cpu".into()],
                attempt_limit: 2,
                completion_audit_required: true,
            });
        } else {
            nodes[0].objective = "Same executable route with different prose.".into();
        }
        PlanAmendment {
            scope: self.scope.clone(),
            disposition: Disposition {
                disposition_id,
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::AmendActive,
                goal_id: Some(prior.goal.goal_id),
                plan_id: Some(prior.plan.plan_id),
                plan_revision: Some(prior.plan.revision + 1),
                occurred_at_ms: at_ms + 1,
                rationale: "owner evidence requires a revised executable route".into(),
            },
            plan: PlanRevisionDraft {
                plan_id: prior.plan.plan_id,
                goal_id: prior.goal.goal_id,
                revision: prior.plan.revision + 1,
                previous_revision: Some(prior.plan.revision),
                previous_integrity_sha256: Some(prior.plan.integrity_sha256),
                source_disposition_id: disposition_id,
                reason: "Amend the route while preserving the immutable goal.".into(),
                budgets: prior.plan.budgets.clone(),
                nodes,
                created_at_ms: at_ms + 2,
            },
            event_id: EventId::new(),
        }
    }
}

#[allow(clippy::too_many_arguments)] // Exact transition fields are intentional test inputs.
fn transition(
    plan_id: PlanId,
    plan_revision: u64,
    node_id: PlanNodeId,
    expected_status: PlanNodeStatus,
    status: PlanNodeStatus,
    at_ms: i64,
    workspace_revision: Option<&str>,
    evidence: Vec<PlanVerificationEvidence>,
) -> PlanNodeTransition {
    PlanNodeTransition {
        event_id: EventId::new(),
        plan_id,
        plan_revision,
        node_id,
        expected_status,
        status,
        occurred_at_ms: at_ms,
        workspace_revision: workspace_revision.map(str::to_owned),
        evidence,
        rationale: format!("controller transition from {expected_status:?} to {status:?}"),
    }
}

fn verification_evidence(
    fixture: &Fixture,
    requirement: &str,
    artifact: bool,
    workspace_revision: &str,
    at_ms: i64,
) -> PlanVerificationEvidence {
    let receipt = fixture
        .evidence
        .put_bytes(format!("{requirement}:{workspace_revision}:{at_ms}").as_bytes())
        .expect("retained verification evidence");
    PlanVerificationEvidence {
        evidence_id: format!("evidence-{requirement}-{at_ms}"),
        verification_key: (!artifact).then(|| requirement.to_owned()),
        artifact_path: artifact.then(|| requirement.to_owned()),
        sha256: receipt.sha256,
        workspace_revision: workspace_revision.into(),
        observed_at_ms: at_ms,
        passed: true,
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)] // The complete durable audit authority chain is one fixture.
fn admit_audited_completion(
    fixture: &Fixture,
    store: &mut MemoryStore,
    plan: &GoalPlanStartReceipt,
    node_id: PlanNodeId,
    workspace_revision: &str,
    verifier_evidence: &[PlanVerificationEvidence],
    at_ms: i64,
) {
    let lease = match store.worker_lease_head(fixture.task_id, WorkerLane::Background) {
        Ok(head) => head,
        Err(MemoryStoreError::NotFound) => {
            let worker_id = WorkerId::new();
            store
                .register_worker(&WorkerRegistrationDraft {
                    worker_id,
                    controller_instance: "coordination-audit-fixture".into(),
                    executable_sha256: Sha256Digest::hash(b"coordination-audit-fixture"),
                    host_boot_sha256: Sha256Digest::hash(b"coordination-audit-boot"),
                    registered_at_ms: at_ms - 20,
                })
                .expect("audit worker registration");
            store
                .claim_worker_lease(
                    &WorkerLeaseClaim {
                        event_id: EventId::new(),
                        expiry_event_id: None,
                        lease_id: WorkerLeaseId::new(),
                        worker_id,
                        task_id: fixture.task_id,
                        lane: WorkerLane::Background,
                        plan_id: plan.plan.plan_id,
                        plan_revision: plan.plan.revision,
                        plan_integrity_sha256: plan.plan.integrity_sha256,
                        expected_generation: 0,
                        claimed_at_ms: at_ms - 19,
                        expires_at_ms: at_ms + 60_000,
                        hard_deadline_at_ms: at_ms + 600_000,
                        reconciliation: Vec::new(),
                    },
                    &fixture.evidence,
                )
                .expect("audit worker lease")
                .head
        }
        Err(error) => panic!("audit worker head: {error}"),
    };
    let node_head = store
        .plan_node_head(plan.plan.plan_id, plan.plan.revision, node_id)
        .expect("verifying node head");
    assert_eq!(node_head.status, PlanNodeStatus::Verifying);
    let requirements = fixture
        .evidence
        .put_bytes(format!("requirements:{node_id}:{workspace_revision}").as_bytes())
        .expect("requirements evidence");
    let artifacts = fixture
        .evidence
        .put_bytes(format!("artifacts:{node_id}:{workspace_revision}").as_bytes())
        .expect("artifact manifest evidence");
    let material = fixture
        .evidence
        .put_bytes(format!("material:{node_id}:{workspace_revision}").as_bytes())
        .expect("candidate material evidence");
    let unresolved = fixture
        .evidence
        .put_bytes(b"[]")
        .expect("unresolved observation evidence");
    let checks = fixture
        .evidence
        .put_bytes(format!("checks:{node_id}:{workspace_revision}").as_bytes())
        .expect("deterministic check evidence");
    let packet = fixture
        .evidence
        .put_bytes(format!("packet:{node_id}:{workspace_revision}").as_bytes())
        .expect("audit packet evidence");
    let verifier_identity = Sha256Digest::hash(b"independent-deterministic-verifier-v1");
    let candidate = store
        .freeze_completion_candidate(
            &CompletionCandidateDraft {
                candidate_id: CompletionCandidateId::new(),
                task_id: fixture.task_id,
                goal_id: plan.goal.goal_id,
                plan_id: plan.plan.plan_id,
                plan_revision: plan.plan.revision,
                plan_integrity_sha256: plan.plan.integrity_sha256,
                node_id,
                node_attempt_count: node_head.attempt_count,
                workspace_revision: workspace_revision.into(),
                candidate_revision_sha256: Sha256Digest::hash(
                    format!("candidate:{node_id}:{workspace_revision}").as_bytes(),
                ),
                requirements_sha256: requirements.sha256,
                artifact_manifest_sha256: artifacts.sha256,
                candidate_material_sha256: material.sha256,
                unresolved_observations_sha256: unresolved.sha256,
                deterministic_checks_sha256: checks.sha256,
                audit_packet_sha256: packet.sha256,
                verifier_identity_sha256: verifier_identity,
                repair_problem_id: None,
                repair_attempt_id: None,
                frozen_at_ms: at_ms,
            },
            &fixture.evidence,
        )
        .expect("frozen completion candidate");
    let audit_request_evidence = fixture
        .evidence
        .put_bytes(format!("audit-request:{}", candidate.candidate_id).as_bytes())
        .expect("audit request evidence");
    let audit_model = Sha256Digest::hash(b"dedicated-audit-model-v1");
    let turn_id = ModelTurnId::new();
    store
        .submit_model_turn(&ModelTurnSubmission {
            event_id: EventId::new(),
            request: ModelTurnRequestDraft {
                turn_id,
                task_id: fixture.task_id,
                lane: WorkerLane::Background,
                worker_id: lease.worker_id,
                lease_id: lease.lease_id,
                lease_generation: lease.generation,
                plan_id: plan.plan.plan_id,
                plan_revision: plan.plan.revision,
                plan_integrity_sha256: plan.plan.integrity_sha256,
                checkpoint_id: lease.last_checkpoint_id,
                checkpoint_sha256: lease.last_checkpoint_sha256,
                priority: ModelTurnPriority::Background,
                model_profile_sha256: audit_model,
                context_sha256: audit_request_evidence.sha256,
                queued_at_ms: at_ms + 1,
                must_start_by_ms: at_ms + 60_000,
                maximum_runtime_ms: 30_000,
            },
        })
        .expect("queued audit model turn");
    let audit_id = CompletionAuditId::new();
    store
        .record_completion_audit_request(
            &CompletionAuditRequestDraft {
                audit_id,
                candidate_id: candidate.candidate_id,
                model_turn_id: turn_id,
                model_identity_sha256: audit_model,
                runtime_identity_sha256: Sha256Digest::hash(b"audit-runtime-v1"),
                request_sha256: audit_request_evidence.sha256,
                requested_at_ms: at_ms + 2,
            },
            &fixture.evidence,
        )
        .expect("durable audit request");
    let (permit_generation, permit_transition_count) = store
        .model_permit_head()
        .expect("audit model permit")
        .map_or((0, 0), |permit| {
            (permit.generation, permit.transition_count)
        });
    let dispatch = store
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id,
            expected_permit_generation: permit_generation,
            expected_permit_transition_count: permit_transition_count,
            occurred_at_ms: at_ms + 2,
        })
        .expect("audit model dispatch");
    let model_result = fixture
        .evidence
        .put_bytes(format!("audit-model-result:{audit_id}").as_bytes())
        .expect("audit model result evidence");
    store
        .settle_model_turn(
            &ModelTurnSettlement {
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                turn_id,
                expected_event_count: 2,
                expected_permit_generation: Some(dispatch.permit.generation),
                expected_permit_transition_count: Some(dispatch.permit.transition_count),
                outcome: ModelTurnOutcome::Completed,
                result_sha256: Some(model_result.sha256),
                settlement_evidence_sha256: model_result.sha256,
                occurred_at_ms: at_ms + 3,
                rationale: "dedicated completion auditor model turn completed".into(),
            },
            &fixture.evidence,
        )
        .expect("audit model settlement");
    let audit_result = fixture
        .evidence
        .put_bytes(b"{\"disposition\":\"no_issue_found\"}")
        .expect("audit result evidence");
    store
        .settle_completion_audit(
            &CompletionAuditSettlement {
                audit_id,
                candidate_id: candidate.candidate_id,
                disposition: CompletionAuditDisposition::NoIssueFound,
                result_sha256: audit_result.sha256,
                repair_problem: None,
                settled_at_ms: at_ms + 4,
            },
            &fixture.evidence,
        )
        .expect("no-issue audit result");
    let summary = fixture
        .evidence
        .put_bytes(b"independent verifier passed")
        .expect("verification summary");
    let verification = fixture
        .evidence
        .put_bytes(b"exact independent verification evidence")
        .expect("verification record");
    store
        .record_completion_verification(
            &CompletionVerificationDraft {
                verification_id: CompletionVerificationId::new(),
                candidate_id: candidate.candidate_id,
                audit_id,
                verifier_identity_sha256: verifier_identity,
                passed: true,
                evidence: verifier_evidence.to_vec(),
                summary_sha256: summary.sha256,
                verification_evidence_sha256: verification.sha256,
                repair_problem: None,
                verified_at_ms: at_ms + 5,
            },
            &fixture.evidence,
        )
        .expect("independent completion verification");
}

#[test]
fn initial_goal_plan_is_atomic_idempotent_and_restart_safe() {
    let (fixture, mut store) = Fixture::new();
    let request = fixture.request(&mut store, 1_800_000_010_000);
    let first = store.start_durable_goal(&request).expect("initial commit");
    let replay = store.start_durable_goal(&request).expect("exact replay");
    assert_eq!(replay, first);
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("logical integrity");
    assert_eq!(report.durable_goals, 1);
    assert_eq!(report.plan_revisions, 1);
    assert_eq!(report.plan_nodes, 3);
    assert_eq!(report.plan_node_dependencies, 1);
    assert_eq!(report.plan_node_heads, 3);
    assert_eq!(report.plan_node_events, 0);
    assert_eq!(report.plan_heads, 1);
    assert_eq!(report.active_goal_heads, 1);
    assert_eq!(report.plan_revision_events, 1);
    drop(store);

    let mut reopened = MemoryStore::open(&fixture.database, 1_800_000_020_000).expect("restart");
    assert_eq!(
        reopened
            .active_goal_plan(fixture.task_id)
            .expect("restart load"),
        first
    );
    assert_eq!(
        reopened
            .start_durable_goal(&request)
            .expect("restart replay"),
        first
    );

    let mut changed_replay = request.clone();
    changed_replay.disposition.rationale = "changed replay must fail".into();
    assert!(matches!(
        reopened.start_durable_goal(&changed_replay),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut changed_plan_replay = request.clone();
    changed_plan_replay.plan.reason = "changed plan under the same disposition".into();
    assert!(matches!(
        reopened.start_durable_goal(&changed_plan_replay),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut changed_event_replay = request;
    changed_event_replay.event_id = EventId::new();
    assert!(matches!(
        reopened.start_durable_goal(&changed_event_replay),
        Err(MemoryStoreError::StaleRevision)
    ));
}

#[test]
fn invalid_graph_and_second_goal_fail_without_partial_state() {
    let (fixture, mut store) = Fixture::new();
    let mut cyclic = fixture.request(&mut store, 1_800_000_030_000);
    let first = cyclic.plan.nodes[0].node_id;
    let second = cyclic.plan.nodes[1].node_id;
    cyclic.plan.nodes[0].parent_node_id = Some(second);
    cyclic.plan.nodes[1].parent_node_id = Some(first);
    assert!(matches!(
        store.start_durable_goal(&cyclic),
        Err(MemoryStoreError::InvalidInput("cyclic plan graph"))
    ));
    let empty = store
        .logical_integrity_report(&fixture.evidence)
        .expect("integrity after rejection");
    assert_eq!(empty.durable_goals, 0);
    assert_eq!(empty.dispositions, 0);

    let valid = fixture.request(&mut store, 1_800_000_040_000);
    store
        .start_durable_goal(&valid)
        .expect("valid initial goal");
    let second_goal = fixture.request(&mut store, 1_800_000_050_000);
    assert!(matches!(
        store.start_durable_goal(&second_goal),
        Err(MemoryStoreError::StaleRevision)
    ));
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("integrity after conflict");
    assert_eq!(report.durable_goals, 1);
    assert_eq!(report.dispositions, 1);
}

#[test]
fn immutable_rows_reject_mutation_and_audit_detects_tampering() {
    let (fixture, mut store) = Fixture::new();
    let request = fixture.request(&mut store, 1_800_000_060_000);
    let receipt = store.start_durable_goal(&request).expect("initial goal");
    drop(store);

    let connection = Connection::open(&fixture.database).expect("raw connection");
    assert!(
        connection
            .execute(
                "UPDATE durable_goals SET created_at_ms = created_at_ms + 1
                 WHERE goal_id = ?1",
                [receipt.goal.goal_id.to_string()],
            )
            .is_err()
    );
    assert!(
        connection
            .execute(
                "DELETE FROM plan_revisions WHERE plan_id = ?1",
                [receipt.plan.plan_id.to_string()],
            )
            .is_err()
    );
    connection
        .execute_batch(
            "DROP TRIGGER durable_goals_no_update;
             UPDATE durable_goals
             SET record_json = json_set(record_json, '$.immutable_objective', 'forged');",
        )
        .expect("inject corruption fixture");
    drop(connection);

    let reopened = MemoryStore::open(&fixture.database, 1_800_000_070_000).expect("reopen");
    assert!(matches!(
        reopened.logical_integrity_report(&fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn schema_migration_is_current_and_plan_digest_is_not_empty() {
    let (fixture, mut store) = Fixture::new();
    let request = fixture.request(&mut store, 1_800_000_080_000);
    let receipt = store.start_durable_goal(&request).expect("initial goal");
    assert_ne!(
        receipt.plan.integrity_sha256,
        Sha256Digest::from_bytes([0; 32])
    );
    drop(store);

    let connection = Connection::open(&fixture.database).expect("schema inspection");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("user version");
    let migration: i64 = connection
        .query_row(
            "SELECT count(*) FROM schema_migrations
             WHERE version = 8 AND name = 'durable-goals-and-plans'",
            [],
            |row| row.get(0),
        )
        .expect("migration record");
    assert_eq!(version, 28);
    assert_eq!(migration, 1);
}

#[test]
fn plan_amendment_requires_a_material_route_and_exact_parent_revision() {
    let (fixture, mut store) = Fixture::new();
    let start = fixture.request(&mut store, 1_800_000_100_000);
    let initial = store.start_durable_goal(&start).expect("initial goal");

    let prose_only = fixture.amendment(&mut store, &initial, 1_800_000_110_000, false);
    assert!(matches!(
        store.amend_durable_plan(&prose_only),
        Err(MemoryStoreError::InvalidInput("plan amendment route"))
    ));

    let amendment = fixture.amendment(&mut store, &initial, 1_800_000_120_000, true);
    let committed = store
        .amend_durable_plan(&amendment)
        .expect("material amendment");
    assert_eq!(committed.plan.revision, 2);
    assert_eq!(committed.plan.nodes.len(), 4);
    assert_eq!(
        store
            .amend_durable_plan(&amendment)
            .expect("exact amendment replay"),
        committed
    );
    let mut changed_amendment_replay = amendment.clone();
    changed_amendment_replay.plan.reason = "changed replay plan".into();
    assert!(matches!(
        store.amend_durable_plan(&changed_amendment_replay),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert_eq!(
        store
            .start_durable_goal(&start)
            .expect("initial exact replay after amendment"),
        initial
    );
    let active = store
        .active_goal_plan(fixture.task_id)
        .expect("active amended plan");
    assert_eq!(active.plan.revision, 2);
    assert_eq!(
        active.plan.integrity_sha256,
        committed.plan.integrity_sha256
    );

    let stale = fixture.amendment(&mut store, &initial, 1_800_000_130_000, true);
    assert!(matches!(
        store.amend_durable_plan(&stale),
        Err(MemoryStoreError::StaleRevision)
    ));
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("amended plan integrity");
    assert_eq!(report.plan_revisions, 2);
    assert_eq!(report.plan_revision_events, 2);
    assert_eq!(report.plan_node_heads, 7);
}

#[test]
#[allow(clippy::too_many_lines)] // One end-to-end state/evidence chain is easier to audit.
fn node_completion_is_dependency_artifact_revision_and_evidence_bound() {
    let (fixture, mut store) = Fixture::new();
    let start = fixture.request(&mut store, 1_800_000_200_000);
    let initial = store.start_durable_goal(&start).expect("initial goal");
    let milestone = initial.plan.nodes[0].node_id;
    let inspect = initial.plan.nodes[1].node_id;
    let verify = initial.plan.nodes[2].node_id;
    assert_eq!(
        store
            .plan_node_head(initial.plan.plan_id, 1, verify)
            .expect("dependent head")
            .status,
        PlanNodeStatus::Pending
    );

    let premature_ready = transition(
        initial.plan.plan_id,
        1,
        verify,
        PlanNodeStatus::Pending,
        PlanNodeStatus::Ready,
        1_800_000_200_010,
        None,
        Vec::new(),
    );
    assert!(matches!(
        store.transition_plan_node(&premature_ready, &fixture.evidence),
        Err(MemoryStoreError::InvalidInput(
            "plan node dependency incomplete"
        ))
    ));

    let inspect_start = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::Ready,
        PlanNodeStatus::InProgress,
        1_800_000_200_020,
        Some("workspace-a"),
        Vec::new(),
    );
    let started = store
        .transition_plan_node(&inspect_start, &fixture.evidence)
        .expect("inspect started");
    assert_eq!(started.head.attempt_count, 1);
    let inspect_verifying = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::InProgress,
        PlanNodeStatus::Verifying,
        1_800_000_200_030,
        Some("workspace-a"),
        Vec::new(),
    );
    store
        .transition_plan_node(&inspect_verifying, &fixture.evidence)
        .expect("inspect verifying");
    let missing_evidence = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::Verifying,
        PlanNodeStatus::Completed,
        1_800_000_200_040,
        Some("workspace-a"),
        Vec::new(),
    );
    assert!(matches!(
        store.transition_plan_node(&missing_evidence, &fixture.evidence),
        Err(MemoryStoreError::InvalidInput("completion evidence"))
    ));
    let inspect_evidence = verification_evidence(
        &fixture,
        "project-map-current",
        false,
        "workspace-a",
        1_800_000_200_041,
    );
    admit_audited_completion(
        &fixture,
        &mut store,
        &initial,
        inspect,
        "workspace-a",
        std::slice::from_ref(&inspect_evidence),
        1_800_000_200_042,
    );
    let inspect_complete = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::Verifying,
        PlanNodeStatus::Completed,
        1_800_000_200_050,
        Some("workspace-a"),
        vec![inspect_evidence],
    );
    store
        .transition_plan_node(&inspect_complete, &fixture.evidence)
        .expect("inspect completed");

    let verify_ready = transition(
        initial.plan.plan_id,
        1,
        verify,
        PlanNodeStatus::Pending,
        PlanNodeStatus::Ready,
        1_800_000_200_060,
        None,
        Vec::new(),
    );
    store
        .transition_plan_node(&verify_ready, &fixture.evidence)
        .expect("dependency released");
    let verify_start = transition(
        initial.plan.plan_id,
        1,
        verify,
        PlanNodeStatus::Ready,
        PlanNodeStatus::InProgress,
        1_800_000_200_070,
        Some("workspace-b"),
        Vec::new(),
    );
    store
        .transition_plan_node(&verify_start, &fixture.evidence)
        .expect("verify started");
    let verify_verifying = transition(
        initial.plan.plan_id,
        1,
        verify,
        PlanNodeStatus::InProgress,
        PlanNodeStatus::Verifying,
        1_800_000_200_080,
        Some("workspace-b"),
        Vec::new(),
    );
    store
        .transition_plan_node(&verify_verifying, &fixture.evidence)
        .expect("verify verifying");
    let verifier_evidence = verification_evidence(
        &fixture,
        "locked-offline-test",
        false,
        "workspace-b",
        1_800_000_200_081,
    );
    let artifact_evidence = verification_evidence(
        &fixture,
        "evidence/verification.json",
        true,
        "workspace-b",
        1_800_000_200_082,
    );
    let artifact_sha256 = artifact_evidence.sha256;
    admit_audited_completion(
        &fixture,
        &mut store,
        &initial,
        verify,
        "workspace-b",
        &[verifier_evidence.clone(), artifact_evidence.clone()],
        1_800_000_200_083,
    );
    let verify_complete = transition(
        initial.plan.plan_id,
        1,
        verify,
        PlanNodeStatus::Verifying,
        PlanNodeStatus::Completed,
        1_800_000_200_090,
        Some("workspace-b"),
        vec![verifier_evidence, artifact_evidence],
    );
    let completed = store
        .transition_plan_node(&verify_complete, &fixture.evidence)
        .expect("verify completed");
    assert_eq!(completed.head.status, PlanNodeStatus::Completed);

    let milestone_start = transition(
        initial.plan.plan_id,
        1,
        milestone,
        PlanNodeStatus::Ready,
        PlanNodeStatus::InProgress,
        1_800_000_200_100,
        Some("workspace-b"),
        Vec::new(),
    );
    store
        .transition_plan_node(&milestone_start, &fixture.evidence)
        .expect("milestone started");
    let milestone_verifying = transition(
        initial.plan.plan_id,
        1,
        milestone,
        PlanNodeStatus::InProgress,
        PlanNodeStatus::Verifying,
        1_800_000_200_110,
        Some("workspace-b"),
        Vec::new(),
    );
    store
        .transition_plan_node(&milestone_verifying, &fixture.evidence)
        .expect("milestone verifying");
    let milestone_evidence = verification_evidence(
        &fixture,
        "plan-complete",
        false,
        "workspace-b",
        1_800_000_200_111,
    );
    admit_audited_completion(
        &fixture,
        &mut store,
        &initial,
        milestone,
        "workspace-b",
        std::slice::from_ref(&milestone_evidence),
        1_800_000_200_112,
    );
    let milestone_complete = transition(
        initial.plan.plan_id,
        1,
        milestone,
        PlanNodeStatus::Verifying,
        PlanNodeStatus::Completed,
        1_800_000_200_120,
        Some("workspace-b"),
        vec![milestone_evidence],
    );
    store
        .transition_plan_node(&milestone_complete, &fixture.evidence)
        .expect("milestone completed");
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("completed plan integrity");
    assert_eq!(report.plan_node_events, 10);
    assert!(
        store
            .plan_node_heads(initial.plan.plan_id, 1)
            .expect("all heads")
            .iter()
            .all(|head| head.status == PlanNodeStatus::Completed)
    );
    std::fs::remove_file(fixture.evidence.object_path(artifact_sha256))
        .expect("remove evidence corruption fixture");
    assert!(store.logical_integrity_report(&fixture.evidence).is_err());
}

#[test]
#[allow(clippy::too_many_lines)] // One restart scenario proves transition replay and persistence.
fn transition_replay_is_exact_and_ordinary_attempts_remain_recoverable() {
    let (fixture, mut store) = Fixture::new();
    let mut start = fixture.request(&mut store, 1_800_000_300_000);
    start.plan.nodes[1].attempt_limit = 1;
    let initial = store.start_durable_goal(&start).expect("initial goal");
    let inspect = initial.plan.nodes[1].node_id;
    let begin = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::Ready,
        PlanNodeStatus::InProgress,
        1_800_000_300_010,
        Some("workspace-failure"),
        Vec::new(),
    );
    let first = store
        .transition_plan_node(&begin, &fixture.evidence)
        .expect("first transition");
    assert_eq!(
        store
            .transition_plan_node(&begin, &fixture.evidence)
            .expect("exact transition replay"),
        first
    );
    let mut changed = begin.clone();
    changed.rationale = "changed replay".into();
    assert!(matches!(
        store.transition_plan_node(&changed, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    let submitted = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::InProgress,
        PlanNodeStatus::Verifying,
        1_800_000_300_015,
        Some("workspace-failure"),
        Vec::new(),
    );
    store
        .transition_plan_node(&submitted, &fixture.evidence)
        .expect("candidate enters verification");
    let repair = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::Verifying,
        PlanNodeStatus::InProgress,
        1_800_000_300_016,
        Some("workspace-failure"),
        Vec::new(),
    );
    let repaired = store
        .transition_plan_node(&repair, &fixture.evidence)
        .expect("qualification finding returns the same assignment to development");
    assert_eq!(repaired.head.attempt_count, 1);
    let failed = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::InProgress,
        PlanNodeStatus::Failed,
        1_800_000_300_020,
        Some("workspace-failure"),
        Vec::new(),
    );
    store
        .transition_plan_node(&failed, &fixture.evidence)
        .expect("failed observation");
    let retry = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::Failed,
        PlanNodeStatus::Ready,
        1_800_000_300_030,
        None,
        Vec::new(),
    );
    store
        .transition_plan_node(&retry, &fixture.evidence)
        .expect("ordinary failure remains recoverable beyond planning hint");
    let second_begin = transition(
        initial.plan.plan_id,
        1,
        inspect,
        PlanNodeStatus::Ready,
        PlanNodeStatus::InProgress,
        1_800_000_300_040,
        Some("workspace-failure-2"),
        Vec::new(),
    );
    store
        .transition_plan_node(&second_begin, &fixture.evidence)
        .expect("second attempt starts despite legacy hint of one");
    assert_eq!(
        store
            .plan_node_head(initial.plan.plan_id, 1, inspect)
            .expect("working head")
            .attempt_count,
        2
    );
    assert_eq!(
        store
            .plan_node_head(initial.plan.plan_id, 1, inspect)
            .expect("working head")
            .status,
        PlanNodeStatus::InProgress
    );
}

#[test]
fn version_eight_upgrade_backfills_exact_initial_node_heads() {
    let (fixture, mut store) = Fixture::new();
    let start = fixture.request(&mut store, 1_800_000_400_000);
    let initial = store.start_durable_goal(&start).expect("initial goal");
    drop(store);

    let connection = Connection::open(&fixture.database).expect("version eight fixture");
    connection
        .execute_batch(
            "DROP TABLE stage_issue_heads;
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
             DELETE FROM schema_migrations WHERE version >= 9;
             PRAGMA user_version = 8;",
        )
        .expect("downgrade to exact version eight");
    drop(connection);

    let reopened =
        MemoryStore::open(&fixture.database, 1_800_000_400_100).expect("upgrade version eight");
    let heads = reopened
        .plan_node_heads(initial.plan.plan_id, 1)
        .expect("backfilled node heads");
    assert_eq!(heads.len(), 3);
    assert!(heads.iter().all(|head| head.attempt_count == 0));
    let report = reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("upgraded logical integrity");
    assert_eq!(report.plan_node_heads, 3);
    assert_eq!(report.plan_node_events, 0);
    drop(reopened);

    let connection = Connection::open(&fixture.database).expect("inspect upgraded schema");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("user version");
    let migration: i64 = connection
        .query_row(
            "SELECT count(*) FROM schema_migrations
             WHERE version = 9 AND name = 'durable-plan-node-state'",
            [],
            |row| row.get(0),
        )
        .expect("migration row");
    assert_eq!(version, 28);
    assert_eq!(migration, 1);
}

#[test]
fn candidate_root_edit_scope_is_durable_but_is_not_an_artifact_or_escape_path() {
    let (fixture, mut store) = Fixture::new();
    let mut request = fixture.request(&mut store, 1_800_000_010_000);
    request.plan.nodes[0].editable_scope = vec![".".into()];
    for invalid in ["../outside", "/outside", "./src"] {
        let mut rejected = request.clone();
        rejected.plan.nodes[0].editable_scope.push(invalid.into());
        assert!(matches!(
            store.start_durable_goal(&rejected),
            Err(MemoryStoreError::InvalidInput("editable scope"))
        ));
    }
    let mut artifact = request.clone();
    artifact.plan.nodes[0].expected_artifacts = vec![".".into()];
    assert!(matches!(
        store.start_durable_goal(&artifact),
        Err(MemoryStoreError::InvalidInput("expected artifacts"))
    ));
    let first = store.start_durable_goal(&request).unwrap();
    drop(store);
    let mut restarted = MemoryStore::open(&fixture.database, 1_800_000_020_000).unwrap();
    assert_eq!(restarted.start_durable_goal(&request).unwrap(), first);
    assert_eq!(
        restarted
            .logical_integrity_report(&fixture.evidence)
            .unwrap()
            .durable_goals,
        1
    );
}
