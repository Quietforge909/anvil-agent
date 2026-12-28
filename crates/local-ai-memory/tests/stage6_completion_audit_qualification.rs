use local_ai_core::{
    BranchId, CompletionAuditId, CompletionCandidateId, CompletionVerificationId, ConversationId,
    DispositionId, EventId, GoalId, InboxEntryId, MessageId, ModelTurnId, OwnerId, PlanId,
    PlanNodeId, ProfileId, ProjectId, RepairAttemptId, RepairProblemId, Sha256Digest, TaskId,
    WorkerId, WorkerLeaseId,
};
use local_ai_memory::{
    CompletionAuditDisposition, CompletionAuditPreparation, CompletionAuditRequest,
    CompletionAuditRequestDraft, CompletionAuditSettlement, CompletionCandidate,
    CompletionCandidateDraft, CompletionVerificationDraft, ContextScope, ConversationCreate,
    Disposition, DispositionKind, DurableGoalDraft, GoalPlanStart, GoalPlanStartReceipt,
    MemoryStore, MemoryStoreError, MessageRole, ModelTurnDispatch, ModelTurnOutcome,
    ModelTurnPriority, ModelTurnRequestDraft, ModelTurnSettlement, ModelTurnStatus,
    ModelTurnSubmission, NewMessage, PlanNodeDefinition, PlanNodeKind, PlanNodeStatus,
    PlanNodeTransition, PlanRevisionDraft, PlanVerificationEvidence, RepairProblemDraft,
    RepairProblemKind, RepairProblemState, WorkerLane, WorkerLeaseClaim, WorkerRegistrationDraft,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use std::collections::BTreeMap;
use tempfile::TempDir;

const BASE_MS: i64 = 1_810_000_000_000;
const WORKSPACE: &str = "completion-audit-workspace-r1";

struct Fixture {
    _root: TempDir,
    database: std::path::PathBuf,
    evidence: EvidenceStore,
    task_id: TaskId,
    start: GoalPlanStartReceipt,
    node_id: PlanNodeId,
}

impl Fixture {
    #[allow(clippy::too_many_lines)]
    fn new() -> (Self, MemoryStore) {
        let root = TempDir::new().expect("completion fixture root");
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
                    content: "Qualify durable pre-completion audit authority.".into(),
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
                scope: scope.clone(),
                disposition: Disposition {
                    disposition_id,
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind: DispositionKind::AmendActive,
                    goal_id: Some(goal_id),
                    plan_id: Some(plan_id),
                    plan_revision: Some(1),
                    occurred_at_ms: BASE_MS + 2,
                    rationale: "owner starts durable audit qualification".into(),
                },
                goal: DurableGoalDraft {
                    goal_id,
                    owner_id: scope.owner_id,
                    profile_id: scope.profile_id,
                    project_id: scope.project_id,
                    conversation_id,
                    task_id,
                    source_message_id,
                    immutable_objective: "Qualify durable completion authority.".into(),
                    success_criteria: vec!["Only an unchanged verifier can complete.".into()],
                    constraints: vec!["Exactly three causal repairs.".into()],
                    non_goals: vec!["Hosted inference.".into()],
                    created_at_ms: BASE_MS + 2,
                },
                plan: PlanRevisionDraft {
                    plan_id,
                    goal_id,
                    revision: 1,
                    previous_revision: None,
                    previous_integrity_sha256: None,
                    source_disposition_id: disposition_id,
                    reason: "One consequential completion node.".into(),
                    budgets: BTreeMap::from([("repairs".into(), 3)]),
                    nodes: vec![PlanNodeDefinition {
                        node_id,
                        parent_node_id: None,
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Produce and independently verify the candidate.".into(),
                        editable_scope: vec!["crates/local-ai-memory".into()],
                        expected_artifacts: vec!["out/result.rs".into()],
                        verification_keys: vec!["cargo-test".into()],
                        capability_requirements: vec!["command.isolated".into()],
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
        let worker_id = WorkerId::new();
        store
            .register_worker(&WorkerRegistrationDraft {
                worker_id,
                controller_instance: "completion-audit-test".into(),
                executable_sha256: Sha256Digest::hash(b"completion-audit-test"),
                host_boot_sha256: Sha256Digest::hash(b"completion-audit-boot"),
                registered_at_ms: BASE_MS + 4,
            })
            .expect("worker");
        store
            .claim_worker_lease(
                &WorkerLeaseClaim {
                    event_id: EventId::new(),
                    expiry_event_id: None,
                    lease_id: WorkerLeaseId::new(),
                    worker_id,
                    task_id,
                    lane: WorkerLane::Background,
                    plan_id,
                    plan_revision: 1,
                    plan_integrity_sha256: start.plan.integrity_sha256,
                    expected_generation: 0,
                    claimed_at_ms: BASE_MS + 5,
                    expires_at_ms: BASE_MS + 1_000_000,
                    hard_deadline_at_ms: BASE_MS + 2_000_000,
                    reconciliation: Vec::new(),
                },
                &evidence,
            )
            .expect("lease");
        transition_node(
            &mut store,
            &evidence,
            plan_id,
            node_id,
            PlanNodeStatus::Ready,
            PlanNodeStatus::InProgress,
            BASE_MS + 10,
            Some(WORKSPACE),
            Vec::new(),
        )
        .expect("node in progress");
        transition_node(
            &mut store,
            &evidence,
            plan_id,
            node_id,
            PlanNodeStatus::InProgress,
            PlanNodeStatus::Verifying,
            BASE_MS + 11,
            Some(WORKSPACE),
            Vec::new(),
        )
        .expect("node verifying");
        (
            Self {
                _root: root,
                database,
                evidence,
                task_id,
                start,
                node_id,
            },
            store,
        )
    }

    fn verifier_evidence(&self, at_ms: i64, passed: bool) -> Vec<PlanVerificationEvidence> {
        [
            ("cargo-test", false, passed),
            ("out/result.rs", true, passed),
        ]
        .into_iter()
        .map(|(requirement, artifact, passed)| {
            let receipt = self
                .evidence
                .put_bytes(format!("{requirement}:{at_ms}:{passed}").as_bytes())
                .expect("verifier evidence");
            PlanVerificationEvidence {
                evidence_id: format!("evidence-{requirement}-{at_ms}"),
                verification_key: (!artifact).then(|| requirement.to_owned()),
                artifact_path: artifact.then(|| requirement.to_owned()),
                sha256: receipt.sha256,
                workspace_revision: WORKSPACE.into(),
                observed_at_ms: at_ms,
                passed,
            }
        })
        .collect()
    }

    fn candidate(
        &self,
        store: &mut MemoryStore,
        label: &str,
        repair: Option<(RepairProblemId, RepairAttemptId)>,
        at_ms: i64,
    ) -> CompletionCandidate {
        self.candidate_result(store, label, repair, at_ms)
            .expect("candidate")
    }

    fn candidate_result(
        &self,
        store: &mut MemoryStore,
        label: &str,
        repair: Option<(RepairProblemId, RepairAttemptId)>,
        at_ms: i64,
    ) -> Result<CompletionCandidate, MemoryStoreError> {
        let put = |name: &str| {
            self.evidence
                .put_bytes(format!("{name}:{label}").as_bytes())
                .expect("candidate evidence")
                .sha256
        };
        store.freeze_completion_candidate(
            &CompletionCandidateDraft {
                candidate_id: CompletionCandidateId::new(),
                task_id: self.task_id,
                goal_id: self.start.goal.goal_id,
                plan_id: self.start.plan.plan_id,
                plan_revision: 1,
                plan_integrity_sha256: self.start.plan.integrity_sha256,
                node_id: self.node_id,
                node_attempt_count: 1,
                workspace_revision: WORKSPACE.into(),
                candidate_revision_sha256: Sha256Digest::hash(label.as_bytes()),
                requirements_sha256: put("requirements"),
                artifact_manifest_sha256: put("artifacts"),
                candidate_material_sha256: put("material"),
                unresolved_observations_sha256: put("observations"),
                deterministic_checks_sha256: put("checks"),
                audit_packet_sha256: put("packet"),
                verifier_identity_sha256: Sha256Digest::hash(b"unchanged-verifier-v1"),
                repair_problem_id: repair.map(|value| value.0),
                repair_attempt_id: repair.map(|value| value.1),
                frozen_at_ms: at_ms,
            },
            &self.evidence,
        )
    }

    fn audit_request(
        &self,
        store: &mut MemoryStore,
        candidate: &CompletionCandidate,
        at_ms: i64,
    ) -> (CompletionAuditRequestDraft, CompletionAuditRequest) {
        let request_evidence = self
            .evidence
            .put_bytes(format!("audit-request:{}", candidate.candidate_id).as_bytes())
            .expect("request evidence");
        let model_identity = Sha256Digest::hash(b"dedicated-auditor-v1");
        let turn_id = ModelTurnId::new();
        let lease = store
            .worker_lease_head(self.task_id, WorkerLane::Background)
            .expect("worker head");
        store
            .submit_model_turn(&ModelTurnSubmission {
                event_id: EventId::new(),
                request: ModelTurnRequestDraft {
                    turn_id,
                    task_id: self.task_id,
                    lane: WorkerLane::Background,
                    worker_id: lease.worker_id,
                    lease_id: lease.lease_id,
                    lease_generation: lease.generation,
                    plan_id: self.start.plan.plan_id,
                    plan_revision: 1,
                    plan_integrity_sha256: self.start.plan.integrity_sha256,
                    checkpoint_id: None,
                    checkpoint_sha256: None,
                    priority: ModelTurnPriority::Background,
                    model_profile_sha256: model_identity,
                    context_sha256: request_evidence.sha256,
                    queued_at_ms: at_ms,
                    must_start_by_ms: at_ms + 60_000,
                    maximum_runtime_ms: 30_000,
                },
            })
            .expect("audit model turn");
        let draft = CompletionAuditRequestDraft {
            audit_id: CompletionAuditId::new(),
            candidate_id: candidate.candidate_id,
            model_turn_id: turn_id,
            model_identity_sha256: model_identity,
            runtime_identity_sha256: Sha256Digest::hash(b"auditor-runtime-v1"),
            request_sha256: request_evidence.sha256,
            requested_at_ms: at_ms + 1,
        };
        let request = store
            .record_completion_audit_request(&draft, &self.evidence)
            .expect("audit request");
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
                occurred_at_ms: at_ms + 1,
            })
            .expect("audit model dispatch");
        let result = self
            .evidence
            .put_bytes(format!("audit-model-result:{}", request.audit_id).as_bytes())
            .expect("audit model result");
        store
            .settle_model_turn(
                &ModelTurnSettlement {
                    event_id: EventId::new(),
                    notification_id: local_ai_core::NotificationId::new(),
                    turn_id,
                    expected_event_count: 2,
                    expected_permit_generation: Some(dispatch.permit.generation),
                    expected_permit_transition_count: Some(dispatch.permit.transition_count),
                    outcome: ModelTurnOutcome::Completed,
                    result_sha256: Some(result.sha256),
                    settlement_evidence_sha256: result.sha256,
                    occurred_at_ms: at_ms + 2,
                    rationale: "dedicated audit model turn completed".into(),
                },
                &self.evidence,
            )
            .expect("audit model settlement");
        (draft, request)
    }

    fn audit_preparation(
        &self,
        store: &MemoryStore,
        label: &str,
        audit_id: CompletionAuditId,
        at_ms: i64,
    ) -> CompletionAuditPreparation {
        let put = |name: &str| {
            self.evidence
                .put_bytes(format!("{name}:{label}").as_bytes())
                .expect("atomic preparation evidence")
                .sha256
        };
        let candidate_id = CompletionCandidateId::new();
        let turn_id = ModelTurnId::new();
        let model_identity_sha256 = Sha256Digest::hash(b"dedicated-auditor-v1");
        let request_sha256 = put("request");
        let lease = store
            .worker_lease_head(self.task_id, WorkerLane::Background)
            .expect("worker head");
        CompletionAuditPreparation {
            candidate: CompletionCandidateDraft {
                candidate_id,
                task_id: self.task_id,
                goal_id: self.start.goal.goal_id,
                plan_id: self.start.plan.plan_id,
                plan_revision: 1,
                plan_integrity_sha256: self.start.plan.integrity_sha256,
                node_id: self.node_id,
                node_attempt_count: 1,
                workspace_revision: WORKSPACE.into(),
                candidate_revision_sha256: Sha256Digest::hash(label.as_bytes()),
                requirements_sha256: put("requirements"),
                artifact_manifest_sha256: put("artifacts"),
                candidate_material_sha256: put("material"),
                unresolved_observations_sha256: put("observations"),
                deterministic_checks_sha256: put("checks"),
                audit_packet_sha256: put("packet"),
                verifier_identity_sha256: Sha256Digest::hash(b"unchanged-verifier-v1"),
                repair_problem_id: None,
                repair_attempt_id: None,
                frozen_at_ms: at_ms,
            },
            turn: ModelTurnSubmission {
                event_id: EventId::new(),
                request: ModelTurnRequestDraft {
                    turn_id,
                    task_id: self.task_id,
                    lane: WorkerLane::Background,
                    worker_id: lease.worker_id,
                    lease_id: lease.lease_id,
                    lease_generation: lease.generation,
                    plan_id: self.start.plan.plan_id,
                    plan_revision: 1,
                    plan_integrity_sha256: self.start.plan.integrity_sha256,
                    checkpoint_id: None,
                    checkpoint_sha256: None,
                    priority: ModelTurnPriority::Background,
                    model_profile_sha256: model_identity_sha256,
                    context_sha256: request_sha256,
                    queued_at_ms: at_ms,
                    must_start_by_ms: at_ms + 60_000,
                    maximum_runtime_ms: 30_000,
                },
            },
            request: CompletionAuditRequestDraft {
                audit_id,
                candidate_id,
                model_turn_id: turn_id,
                model_identity_sha256,
                runtime_identity_sha256: Sha256Digest::hash(b"auditor-runtime-v1"),
                request_sha256,
                requested_at_ms: at_ms,
            },
        }
    }

    fn settle_audit(
        &self,
        store: &mut MemoryStore,
        candidate: &CompletionCandidate,
        audit_id: CompletionAuditId,
        disposition: CompletionAuditDisposition,
        problem: Option<RepairProblemDraft>,
        at_ms: i64,
    ) {
        let result = self
            .evidence
            .put_bytes(format!("audit-result:{audit_id}:{disposition:?}:{at_ms}").as_bytes())
            .expect("audit result");
        store
            .settle_completion_audit(
                &CompletionAuditSettlement {
                    audit_id,
                    candidate_id: candidate.candidate_id,
                    disposition,
                    result_sha256: result.sha256,
                    repair_problem: problem,
                    settled_at_ms: at_ms,
                },
                &self.evidence,
            )
            .expect("audit settlement");
    }

    fn verification(
        &self,
        store: &mut MemoryStore,
        candidate: &CompletionCandidate,
        audit_id: CompletionAuditId,
        passed: bool,
        problem: Option<RepairProblemDraft>,
        at_ms: i64,
    ) {
        let summary = self
            .evidence
            .put_bytes(format!("verification-summary:{passed}:{at_ms}").as_bytes())
            .expect("summary");
        let record = self
            .evidence
            .put_bytes(format!("verification-record:{passed}:{at_ms}").as_bytes())
            .expect("verification record");
        store
            .record_completion_verification(
                &CompletionVerificationDraft {
                    verification_id: CompletionVerificationId::new(),
                    candidate_id: candidate.candidate_id,
                    audit_id,
                    verifier_identity_sha256: Sha256Digest::hash(b"unchanged-verifier-v1"),
                    passed,
                    evidence: self.verifier_evidence(at_ms - 1, passed),
                    summary_sha256: summary.sha256,
                    verification_evidence_sha256: record.sha256,
                    repair_problem: problem,
                    verified_at_ms: at_ms,
                },
                &self.evidence,
            )
            .expect("completion verification");
    }

    fn problem(&self, at_ms: i64) -> RepairProblemDraft {
        let observation = self
            .evidence
            .put_bytes(b"normalized root failure observation")
            .expect("problem observation");
        RepairProblemDraft {
            problem_id: RepairProblemId::new(),
            goal_id: self.start.goal.goal_id,
            normalized_lineage_sha256: Sha256Digest::hash(b"stable-causal-lineage-v1"),
            kind: RepairProblemKind::IntegrationGap,
            initial_observation_sha256: observation.sha256,
            opened_at_ms: at_ms,
        }
    }

    fn complete(
        &self,
        store: &mut MemoryStore,
        evidence: Vec<PlanVerificationEvidence>,
        at_ms: i64,
    ) -> Result<(), MemoryStoreError> {
        transition_node(
            store,
            &self.evidence,
            self.start.plan.plan_id,
            self.node_id,
            PlanNodeStatus::Verifying,
            PlanNodeStatus::Completed,
            at_ms,
            Some(WORKSPACE),
            evidence,
        )
        .map(|_| ())
    }
}

#[allow(clippy::too_many_arguments)]
fn transition_node(
    store: &mut MemoryStore,
    evidence_store: &EvidenceStore,
    plan_id: PlanId,
    node_id: PlanNodeId,
    expected_status: PlanNodeStatus,
    status: PlanNodeStatus,
    at_ms: i64,
    workspace_revision: Option<&str>,
    evidence: Vec<PlanVerificationEvidence>,
) -> Result<local_ai_memory::PlanNodeTransitionReceipt, MemoryStoreError> {
    store.transition_plan_node(
        &PlanNodeTransition {
            event_id: EventId::new(),
            plan_id,
            plan_revision: 1,
            node_id,
            expected_status,
            status,
            occurred_at_ms: at_ms,
            workspace_revision: workspace_revision.map(str::to_owned),
            evidence,
            rationale: "completion audit qualification transition".into(),
        },
        evidence_store,
    )
}

#[test]
fn one_generation_replay_and_unchanged_verifier_survive_restart() {
    let (fixture, mut store) = Fixture::new();
    let candidate = fixture.candidate(&mut store, "candidate-v1", None, BASE_MS + 20);
    let (audit_draft, request) = fixture.audit_request(&mut store, &candidate, BASE_MS + 21);
    assert_eq!(
        store
            .record_completion_audit_request(&audit_draft, &fixture.evidence)
            .expect("exact request replay"),
        request
    );
    let mut second_generation = audit_draft.clone();
    second_generation.audit_id = CompletionAuditId::new();
    assert!(matches!(
        store.record_completion_audit_request(&second_generation, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    fixture.settle_audit(
        &mut store,
        &candidate,
        request.audit_id,
        CompletionAuditDisposition::NoIssueFound,
        None,
        BASE_MS + 23,
    );
    let passed = fixture.verifier_evidence(BASE_MS + 24, true);
    assert!(matches!(
        fixture.complete(&mut store, passed.clone(), BASE_MS + 25),
        Err(MemoryStoreError::InvalidInput(
            "independent completion verification"
        ))
    ));
    fixture.verification(
        &mut store,
        &candidate,
        request.audit_id,
        true,
        None,
        BASE_MS + 26,
    );
    assert!(matches!(
        fixture.candidate_result(&mut store, "late-candidate", None, BASE_MS + 27),
        Err(MemoryStoreError::StaleRevision)
    ));
    drop(store);
    let mut reopened = MemoryStore::open(&fixture.database, BASE_MS + 28).expect("restart");
    reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("restart integrity");
    fixture
        .complete(
            &mut reopened,
            fixture.verifier_evidence(BASE_MS + 25, true),
            BASE_MS + 29,
        )
        .expect("audited completion");
    let report = reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("completed integrity");
    assert_eq!(report.completion_candidates, 1);
    assert_eq!(report.completion_audit_requests, 1);
    assert_eq!(report.completion_audit_results, 1);
    assert_eq!(report.completion_verifications, 1);
}

#[test]
fn audit_preparation_is_atomic_and_retains_one_queued_generation_across_restart() {
    let (fixture, mut store) = Fixture::new();
    let prior = fixture.candidate(&mut store, "atomic-prior", None, BASE_MS + 20);
    let (_, prior_request) = fixture.audit_request(&mut store, &prior, BASE_MS + 21);

    let mut preparation = fixture.audit_preparation(
        &store,
        "atomic-candidate",
        prior_request.audit_id,
        BASE_MS + 30,
    );
    let candidate_revision = preparation.candidate.candidate_revision_sha256;
    let turn_id = preparation.turn.request.turn_id;
    assert!(matches!(
        store.prepare_completion_audit(&preparation, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert!(
        store
            .completion_audit_replay_state(
                fixture.start.plan.plan_id,
                1,
                fixture.node_id,
                1,
                candidate_revision,
            )
            .expect("rolled-back candidate query")
            .is_none()
    );
    assert!(matches!(
        store.model_turn_head(turn_id),
        Err(MemoryStoreError::NotFound)
    ));

    preparation.request.audit_id = CompletionAuditId::new();
    let receipt = store
        .prepare_completion_audit(&preparation, &fixture.evidence)
        .expect("atomic preparation");
    assert_eq!(
        receipt.candidate.candidate_revision_sha256,
        candidate_revision
    );
    assert_eq!(receipt.turn.head.status, ModelTurnStatus::Queued);
    assert_eq!(receipt.turn.head.event_count, 1);
    assert_eq!(receipt.request.model_turn_id, turn_id);
    drop(store);

    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 31).expect("restart");
    let replay = reopened
        .completion_audit_replay_state(
            fixture.start.plan.plan_id,
            1,
            fixture.node_id,
            1,
            candidate_revision,
        )
        .expect("replay query")
        .expect("atomic replay state");
    assert_eq!(replay.candidate, receipt.candidate);
    assert_eq!(replay.request, Some(receipt.request));
    assert!(replay.result.is_none());
    assert!(replay.verification.is_none());
    assert_eq!(
        reopened
            .model_turn_head(turn_id)
            .expect("queued turn")
            .status,
        ModelTurnStatus::Queued
    );
    reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("atomic restart integrity");
}

#[test]
fn early_repairs_can_pass_without_changing_the_causal_lineage() {
    for success_ordinal in 1_u64..=2 {
        let (fixture, mut store) = Fixture::new();
        let problem = fixture.problem(BASE_MS + 30);
        let initial = fixture.candidate(
            &mut store,
            &format!("repair-{success_ordinal}-initial"),
            None,
            BASE_MS + 29,
        );
        let (_, audit) = fixture.audit_request(&mut store, &initial, BASE_MS + 30);
        fixture.settle_audit(
            &mut store,
            &initial,
            audit.audit_id,
            CompletionAuditDisposition::RepairRequired,
            Some(problem.clone()),
            BASE_MS + 32,
        );

        for failed_ordinal in 1..success_ordinal {
            let at_ms = BASE_MS + 40 + i64::try_from(failed_ordinal).expect("small ordinal") * 10;
            let candidate = fixture.candidate(
                &mut store,
                &format!("repair-{success_ordinal}-failed-{failed_ordinal}"),
                Some((problem.problem_id, RepairAttemptId::new())),
                at_ms,
            );
            let (_, audit) = fixture.audit_request(&mut store, &candidate, at_ms + 1);
            fixture.settle_audit(
                &mut store,
                &candidate,
                audit.audit_id,
                CompletionAuditDisposition::RepairRequired,
                Some(problem.clone()),
                at_ms + 3,
            );
            assert_eq!(
                store
                    .repair_problem_head(problem.problem_id)
                    .expect("failed repair head")
                    .failed_repairs,
                failed_ordinal
            );
        }

        let success_at_ms = BASE_MS + 80;
        let successful = fixture.candidate(
            &mut store,
            &format!("repair-{success_ordinal}-successful"),
            Some((problem.problem_id, RepairAttemptId::new())),
            success_at_ms,
        );
        let (_, audit) = fixture.audit_request(&mut store, &successful, success_at_ms + 1);
        fixture.settle_audit(
            &mut store,
            &successful,
            audit.audit_id,
            CompletionAuditDisposition::NoIssueFound,
            None,
            success_at_ms + 3,
        );
        fixture.verification(
            &mut store,
            &successful,
            audit.audit_id,
            true,
            None,
            success_at_ms + 5,
        );
        let head = store
            .repair_problem_head(problem.problem_id)
            .expect("resolved repair head");
        assert_eq!(head.state, RepairProblemState::Resolved);
        assert_eq!(head.failed_repairs, success_ordinal - 1);
        fixture
            .complete(
                &mut store,
                fixture.verifier_evidence(success_at_ms + 4, true),
                success_at_ms + 6,
            )
            .expect("bounded repair completion");
        store
            .logical_integrity_report(&fixture.evidence)
            .expect("bounded repair integrity");
    }
}

#[test]
fn more_than_three_repair_failures_survive_reopen_without_ending_work() {
    let (fixture, mut store) = Fixture::new();
    let problem = fixture.problem(BASE_MS + 90);
    let initial = fixture.candidate(&mut store, "restart-initial", None, BASE_MS + 89);
    let (_, audit) = fixture.audit_request(&mut store, &initial, BASE_MS + 90);
    fixture.settle_audit(
        &mut store,
        &initial,
        audit.audit_id,
        CompletionAuditDisposition::RepairRequired,
        Some(problem.clone()),
        BASE_MS + 92,
    );

    for ordinal in 1_u64..=5 {
        drop(store);
        let ordinal_ms = i64::try_from(ordinal).expect("small ordinal") * 10;
        store = MemoryStore::open(&fixture.database, BASE_MS + 100 + ordinal_ms)
            .expect("reopen between repair observations");
        let at_ms = BASE_MS + 101 + ordinal_ms;
        let candidate = fixture.candidate(
            &mut store,
            &format!("restart-repair-{ordinal}"),
            Some((problem.problem_id, RepairAttemptId::new())),
            at_ms,
        );
        let (_, audit) = fixture.audit_request(&mut store, &candidate, at_ms + 1);
        fixture.settle_audit(
            &mut store,
            &candidate,
            audit.audit_id,
            CompletionAuditDisposition::RepairRequired,
            Some(problem.clone()),
            at_ms + 3,
        );
        let head = store
            .repair_problem_head(problem.problem_id)
            .expect("repair head after reopen");
        assert_eq!(head.failed_repairs, ordinal);
        assert_eq!(head.state, RepairProblemState::Open);
    }

    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 200).expect("final reopen");
    let head = reopened
        .repair_problem_head(problem.problem_id)
        .expect("open repair head after final reopen");
    assert_eq!(head.state, RepairProblemState::Open);
    assert_eq!(head.failed_repairs, 5);
    assert!(
        reopened
            .exhausted_repairs_requiring_replan(fixture.start.goal.goal_id)
            .expect("legacy exhausted repair query")
            .is_empty()
    );
    reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("restart persistent-repair integrity");
}

#[test]
fn later_repair_can_pass_without_resetting_the_causal_lineage() {
    let (fixture, mut store) = Fixture::new();
    let problem = fixture.problem(BASE_MS + 30);
    let initial = fixture.candidate(&mut store, "initial", None, BASE_MS + 29);
    let (_, audit) = fixture.audit_request(&mut store, &initial, BASE_MS + 30);
    fixture.settle_audit(
        &mut store,
        &initial,
        audit.audit_id,
        CompletionAuditDisposition::RepairRequired,
        Some(problem.clone()),
        BASE_MS + 32,
    );
    assert_eq!(
        store
            .repair_problem_head(problem.problem_id)
            .expect("initial problem")
            .failed_repairs,
        0
    );
    for ordinal in 1_u64..=2 {
        let ordinal_ms = i64::try_from(ordinal).expect("small ordinal") * 10;
        let candidate = fixture.candidate(
            &mut store,
            &format!("repair-{ordinal}"),
            Some((problem.problem_id, RepairAttemptId::new())),
            BASE_MS + 40 + ordinal_ms,
        );
        let (_, audit) = fixture.audit_request(&mut store, &candidate, BASE_MS + 41 + ordinal_ms);
        fixture.settle_audit(
            &mut store,
            &candidate,
            audit.audit_id,
            CompletionAuditDisposition::RepairRequired,
            Some(problem.clone()),
            BASE_MS + 43 + ordinal_ms,
        );
        assert_eq!(
            store
                .repair_problem_head(problem.problem_id)
                .expect("repair failure")
                .failed_repairs,
            ordinal
        );
    }
    let third = fixture.candidate(
        &mut store,
        "repair-3",
        Some((problem.problem_id, RepairAttemptId::new())),
        BASE_MS + 70,
    );
    let (_, audit) = fixture.audit_request(&mut store, &third, BASE_MS + 71);
    fixture.settle_audit(
        &mut store,
        &third,
        audit.audit_id,
        CompletionAuditDisposition::NoIssueFound,
        None,
        BASE_MS + 73,
    );
    fixture.verification(&mut store, &third, audit.audit_id, true, None, BASE_MS + 75);
    let head = store
        .repair_problem_head(problem.problem_id)
        .expect("resolved head");
    assert_eq!(head.state, RepairProblemState::Resolved);
    assert_eq!(head.failed_repairs, 2);
    fixture
        .complete(
            &mut store,
            fixture.verifier_evidence(BASE_MS + 74, true),
            BASE_MS + 76,
        )
        .expect("third repair completion");
}

#[test]
fn repeated_failures_stay_open_and_lineage_rename_cannot_hide_the_problem() {
    let (fixture, mut store) = Fixture::new();
    let problem = fixture.problem(BASE_MS + 90);
    let initial = fixture.candidate(&mut store, "exhaust-initial", None, BASE_MS + 89);
    let (_, audit) = fixture.audit_request(&mut store, &initial, BASE_MS + 90);
    fixture.settle_audit(
        &mut store,
        &initial,
        audit.audit_id,
        CompletionAuditDisposition::RepairRequired,
        Some(problem.clone()),
        BASE_MS + 92,
    );
    for ordinal in 1_u64..=5 {
        let ordinal_ms = i64::try_from(ordinal).expect("small ordinal") * 10;
        let candidate = fixture.candidate(
            &mut store,
            &format!("persistent-repair-{ordinal}"),
            Some((problem.problem_id, RepairAttemptId::new())),
            BASE_MS + 100 + ordinal_ms,
        );
        let (_, audit) = fixture.audit_request(&mut store, &candidate, BASE_MS + 101 + ordinal_ms);
        fixture.settle_audit(
            &mut store,
            &candidate,
            audit.audit_id,
            CompletionAuditDisposition::RepairRequired,
            Some(problem.clone()),
            BASE_MS + 103 + ordinal_ms,
        );
    }
    let head = store
        .repair_problem_head(problem.problem_id)
        .expect("persistent repair head");
    assert_eq!(head.state, RepairProblemState::Open);
    assert_eq!(head.failed_repairs, 5);

    let sixth = fixture.candidate(
        &mut store,
        "persistent-repair-6",
        Some((problem.problem_id, RepairAttemptId::new())),
        BASE_MS + 160,
    );
    assert_eq!(
        store
            .repair_problem_head(problem.problem_id)
            .expect("sixth active repair")
            .current_attempt_id,
        sixth.repair_attempt_id
    );

    let renamed = fixture.candidate(&mut store, "renamed-initial", None, BASE_MS + 161);
    let (_, renamed_audit) = fixture.audit_request(&mut store, &renamed, BASE_MS + 162);
    let mut renamed_problem = problem.clone();
    renamed_problem.problem_id = RepairProblemId::new();
    renamed_problem.opened_at_ms = BASE_MS + 161;
    let renamed_result = fixture
        .evidence
        .put_bytes(b"renamed problem result")
        .expect("renamed result");
    assert!(matches!(
        store.settle_completion_audit(
            &CompletionAuditSettlement {
                audit_id: renamed_audit.audit_id,
                candidate_id: renamed.candidate_id,
                disposition: CompletionAuditDisposition::RepairRequired,
                result_sha256: renamed_result.sha256,
                repair_problem: Some(renamed_problem),
                settled_at_ms: BASE_MS + 164,
            },
            &fixture.evidence,
        ),
        Err(MemoryStoreError::StaleRevision)
    ));
}

// Historical Design 0018 fixture retained in source so a future migration
// test can seed and verify an already-exhausted three-attempt chain. Design
// 0026 no longer permits production code to create this state.
#[cfg(any())]
#[test]
#[allow(clippy::too_many_lines)]
fn legacy_exhausted_approach_atomically_continues_same_goal_under_a_novel_plan() {
    let (fixture, mut store) = Fixture::new();
    let problem = fixture.problem(BASE_MS + 90);
    let initial = fixture.candidate(&mut store, "continue-initial", None, BASE_MS + 89);
    let (_, audit) = fixture.audit_request(&mut store, &initial, BASE_MS + 90);
    fixture.settle_audit(
        &mut store,
        &initial,
        audit.audit_id,
        CompletionAuditDisposition::RepairRequired,
        Some(problem.clone()),
        BASE_MS + 92,
    );

    let mut terminal_candidate = None;
    let mut terminal_attempt_id = None;
    let mut terminal_failure_sha256 = None;
    for ordinal in 1_u8..=3 {
        let attempt_id = RepairAttemptId::new();
        let at_ms = BASE_MS + 100 + i64::from(ordinal) * 10;
        let candidate = fixture.candidate(
            &mut store,
            &format!("continue-repair-{ordinal}"),
            Some((problem.problem_id, attempt_id)),
            at_ms,
        );
        let (_, audit) = fixture.audit_request(&mut store, &candidate, at_ms + 1);
        let failure_at_ms = at_ms + 3;
        fixture.settle_audit(
            &mut store,
            &candidate,
            audit.audit_id,
            CompletionAuditDisposition::RepairRequired,
            Some(problem.clone()),
            failure_at_ms,
        );
        if ordinal == 3 {
            terminal_failure_sha256 = Some(
                fixture
                    .evidence
                    .put_bytes(
                        format!(
                            "audit-result:{}:{:?}:{}",
                            audit.audit_id,
                            CompletionAuditDisposition::RepairRequired,
                            failure_at_ms
                        )
                        .as_bytes(),
                    )
                    .expect("terminal failure evidence")
                    .sha256,
            );
            terminal_candidate = Some(candidate);
            terminal_attempt_id = Some(attempt_id);
        }
    }
    let terminal = terminal_candidate.expect("terminal candidate");
    assert_eq!(
        store
            .repair_problem_head(problem.problem_id)
            .expect("exhausted repair head")
            .state,
        RepairProblemState::Exhausted
    );
    assert_eq!(
        store
            .exhausted_repairs_requiring_replan(fixture.start.goal.goal_id)
            .expect("pending causal replan"),
        vec![problem.problem_id]
    );

    let prior_hypothesis = fixture
        .evidence
        .put_bytes(fixture.start.plan.reason.as_bytes())
        .expect("prior hypothesis");
    let new_hypothesis_text = "Use revision-aware project search before editing instead of relying on the monolithic snapshot.";
    let new_hypothesis = fixture
        .evidence
        .put_bytes(new_hypothesis_text.as_bytes())
        .expect("new hypothesis");
    let material_change_text =
        "Change the executable tool route to project map and project search before mutation.";
    let material_change = fixture
        .evidence
        .put_bytes(material_change_text.as_bytes())
        .expect("material change");
    let discriminating_check_text = "The successor must freeze a candidate only after the revision-aware inspection route runs.";
    let discriminating_check = fixture
        .evidence
        .put_bytes(discriminating_check_text.as_bytes())
        .expect("discriminating check");

    let disposition_id = DispositionId::new();
    let mut successor_nodes = fixture.start.plan.nodes.clone();
    successor_nodes[0].tool_focus = Some(PlanToolFocus {
        preferred_tools: vec!["project.map".into(), "project.search".into()],
        allow_additional_tool_requests: true,
        reason: "Inspect exact revision-aware symbols before attempting the successor patch."
            .into(),
    });
    let request = CausalPlanAmendment {
        scope: fixture.scope.clone(),
        controller_message_id: MessageId::new(),
        controller_inbox_entry_id: InboxEntryId::new(),
        rationale: "Three repairs rejected the monolithic route; continue the owner goal with a falsifiable decomposition.".into(),
        replan: CausalReplanDraft {
            replan_id: CausalReplanId::new(),
            goal_id: fixture.start.goal.goal_id,
            exhausted_problem_id: problem.problem_id,
            exhausted_attempt_id: terminal_attempt_id.expect("terminal repair attempt"),
            exhausted_candidate_id: terminal.candidate_id,
            exhausted_lineage_sha256: problem.normalized_lineage_sha256,
            prior_plan_id: fixture.start.plan.plan_id,
            prior_plan_revision: fixture.start.plan.revision,
            prior_plan_integrity_sha256: fixture.start.plan.integrity_sha256,
            prior_node_id: fixture.node_id,
            failure_evidence_sha256: terminal_failure_sha256.expect("terminal failure digest"),
            prior_hypothesis_sha256: prior_hypothesis.sha256,
            new_hypothesis: new_hypothesis_text.into(),
            new_hypothesis_sha256: new_hypothesis.sha256,
            material_change_kind: CausalMaterialChangeKind::Tool,
            material_change_summary: material_change_text.into(),
            material_change_sha256: material_change.sha256,
            discriminating_check: discriminating_check_text.into(),
            discriminating_check_sha256: discriminating_check.sha256,
            requirements_sha256: terminal.requirements_sha256,
            verifier_identity_sha256: terminal.verifier_identity_sha256,
            created_at_ms: BASE_MS + 200,
        },
        plan: PlanRevisionDraft {
            plan_id: fixture.start.plan.plan_id,
            goal_id: fixture.start.goal.goal_id,
            revision: 2,
            previous_revision: Some(1),
            previous_integrity_sha256: Some(fixture.start.plan.integrity_sha256),
            source_disposition_id: disposition_id,
            reason: "Reject the exhausted monolithic approach and require a revision-aware inspection route.".into(),
            budgets: fixture.start.plan.budgets.clone(),
            nodes: successor_nodes,
            created_at_ms: BASE_MS + 201,
        },
        event_id: EventId::new(),
    };

    let mut prose_only = request.clone();
    prose_only.plan.nodes = fixture.start.plan.nodes.clone();
    prose_only.plan.reason = "Rename the same route without changing its executable shape.".into();
    assert!(matches!(
        store.amend_after_exhausted_repair(&prose_only, &fixture.evidence),
        Err(MemoryStoreError::InvalidInput("causal replan route"))
    ));

    let receipt = store
        .amend_after_exhausted_repair(&request, &fixture.evidence)
        .expect("causally novel successor plan");
    assert_eq!(receipt.replan.successor_plan_revision, 2);
    assert_eq!(
        receipt.amendment.active_goal_head.goal_id,
        fixture.start.goal.goal_id
    );
    assert_eq!(receipt.amendment.active_goal_head.plan_revision, 2);
    assert_eq!(
        store
            .causal_replan(receipt.replan.replan_id)
            .expect("load causal replan"),
        receipt.replan
    );
    assert!(
        store
            .exhausted_repairs_requiring_replan(fixture.start.goal.goal_id)
            .expect("settled causal replans")
            .is_empty()
    );
    assert_eq!(
        store
            .amend_after_exhausted_repair(&request, &fixture.evidence)
            .expect("exact causal replan replay"),
        receipt
    );

    drop(store);
    let mut store = MemoryStore::open(&fixture.database, BASE_MS + 202).expect("restart store");
    assert_eq!(
        store
            .amend_after_exhausted_repair(&request, &fixture.evidence)
            .expect("causal replan replay after restart"),
        receipt
    );
    let active = store
        .active_goal_plan(fixture.task_id)
        .expect("continued active goal");
    assert_eq!(active.goal.goal_id, fixture.start.goal.goal_id);
    assert_eq!(active.plan.revision, 2);
    assert_eq!(
        store
            .repair_problem_head(problem.problem_id)
            .expect("original exhausted lineage retained")
            .state,
        RepairProblemState::Exhausted
    );

    store
        .transition_plan_node(
            &PlanNodeTransition {
                event_id: EventId::new(),
                plan_id: active.plan.plan_id,
                plan_revision: 2,
                node_id: fixture.node_id,
                expected_status: PlanNodeStatus::Ready,
                status: PlanNodeStatus::InProgress,
                occurred_at_ms: BASE_MS + 210,
                workspace_revision: Some("causal-successor-r2".into()),
                evidence: Vec::new(),
                rationale: "start successor implementation".into(),
            },
            &fixture.evidence,
        )
        .expect("successor start");
    store
        .transition_plan_node(
            &PlanNodeTransition {
                event_id: EventId::new(),
                plan_id: active.plan.plan_id,
                plan_revision: 2,
                node_id: fixture.node_id,
                expected_status: PlanNodeStatus::InProgress,
                status: PlanNodeStatus::Verifying,
                occurred_at_ms: BASE_MS + 211,
                workspace_revision: Some("causal-successor-r2".into()),
                evidence: Vec::new(),
                rationale: "freeze successor candidate".into(),
            },
            &fixture.evidence,
        )
        .expect("successor verifying");

    let put = |name: &str| {
        fixture
            .evidence
            .put_bytes(format!("causal-successor:{name}").as_bytes())
            .expect("successor evidence")
            .sha256
    };
    let candidate = CompletionCandidateDraft {
        candidate_id: CompletionCandidateId::new(),
        task_id: fixture.task_id,
        goal_id: fixture.start.goal.goal_id,
        plan_id: active.plan.plan_id,
        plan_revision: 2,
        plan_integrity_sha256: active.plan.integrity_sha256,
        node_id: fixture.node_id,
        node_attempt_count: 1,
        workspace_revision: "causal-successor-r2".into(),
        candidate_revision_sha256: Sha256Digest::hash(b"causal-successor-candidate"),
        requirements_sha256: terminal.requirements_sha256,
        artifact_manifest_sha256: put("artifacts"),
        candidate_material_sha256: put("material"),
        unresolved_observations_sha256: put("observations"),
        deterministic_checks_sha256: put("checks"),
        audit_packet_sha256: put("packet"),
        verifier_identity_sha256: terminal.verifier_identity_sha256,
        repair_problem_id: None,
        repair_attempt_id: None,
        frozen_at_ms: BASE_MS + 212,
    };
    let mut changed_requirements = candidate.clone();
    changed_requirements.candidate_id = CompletionCandidateId::new();
    changed_requirements.candidate_revision_sha256 =
        Sha256Digest::hash(b"causal-successor-changed-requirements");
    changed_requirements.requirements_sha256 = put("changed-requirements");
    assert!(matches!(
        store.freeze_completion_candidate(&changed_requirements, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    store
        .freeze_completion_candidate(&candidate, &fixture.evidence)
        .expect("successor preserves requirements and verifier");
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("causal continuation integrity");
    assert_eq!(integrity.causal_replans, 1);

    drop(store);
    let connection = Connection::open(&fixture.database).expect("causal replan trigger connection");
    assert!(
        connection
            .execute(
                "UPDATE causal_replans SET created_at_ms = created_at_ms + 1 WHERE replan_id = ?1",
                [receipt.replan.replan_id.to_string()],
            )
            .is_err()
    );
}

#[test]
fn abort_and_verifier_disagreement_never_authorize_completion() {
    let (fixture, mut store) = Fixture::new();
    let aborted = fixture.candidate(&mut store, "aborted", None, BASE_MS + 170);
    let (_, abort_audit) = fixture.audit_request(&mut store, &aborted, BASE_MS + 171);
    fixture.settle_audit(
        &mut store,
        &aborted,
        abort_audit.audit_id,
        CompletionAuditDisposition::Abort,
        None,
        BASE_MS + 173,
    );
    assert!(matches!(
        fixture.complete(
            &mut store,
            fixture.verifier_evidence(BASE_MS + 174, true),
            BASE_MS + 175,
        ),
        Err(MemoryStoreError::InvalidInput(
            "independent completion verification"
        ))
    ));

    let candidate = fixture.candidate(&mut store, "false-confidence", None, BASE_MS + 180);
    let (_, audit) = fixture.audit_request(&mut store, &candidate, BASE_MS + 181);
    fixture.settle_audit(
        &mut store,
        &candidate,
        audit.audit_id,
        CompletionAuditDisposition::NoIssueFound,
        None,
        BASE_MS + 183,
    );
    let problem = fixture.problem(BASE_MS + 184);
    fixture.verification(
        &mut store,
        &candidate,
        audit.audit_id,
        false,
        Some(problem.clone()),
        BASE_MS + 186,
    );
    assert_eq!(
        store
            .repair_problem_head(problem.problem_id)
            .expect("verifier repair")
            .failed_repairs,
        0
    );
    assert!(matches!(
        fixture.complete(
            &mut store,
            fixture.verifier_evidence(BASE_MS + 187, true),
            BASE_MS + 188,
        ),
        Err(MemoryStoreError::InvalidInput(
            "independent completion verification"
        ))
    ));
}

#[test]
fn immutable_rows_and_logical_audit_detect_tampering() {
    let (fixture, mut store) = Fixture::new();
    let candidate = fixture.candidate(&mut store, "tamper", None, BASE_MS + 200);
    let (_, audit) = fixture.audit_request(&mut store, &candidate, BASE_MS + 201);
    fixture.settle_audit(
        &mut store,
        &candidate,
        audit.audit_id,
        CompletionAuditDisposition::NoIssueFound,
        None,
        BASE_MS + 203,
    );
    store
        .logical_integrity_report(&fixture.evidence)
        .expect("clean logical audit");
    drop(store);
    let connection = Connection::open(&fixture.database).expect("tamper connection");
    assert!(
        connection
            .execute(
                "UPDATE completion_audit_results SET disposition = 'abort' WHERE audit_id = ?1",
                [audit.audit_id.to_string()],
            )
            .is_err()
    );
    connection
        .execute_batch(
            "DROP TRIGGER completion_audit_results_no_update;
             UPDATE completion_audit_results
             SET record_json = json_set(record_json, '$.disposition', 'abort');",
        )
        .expect("inject audit corruption");
    drop(connection);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 204).expect("reopen");
    assert!(matches!(
        reopened.logical_integrity_report(&fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}
