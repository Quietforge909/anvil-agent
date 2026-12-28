use local_ai_controller::{
    CodingChangeProfile, CodingContextRoute, CodingContextRoutePolicy, FailureRelation,
    ModelPortfolioRole, ModelRoleAdmission, ModelRoleRegistry, PersistentWorkbench,
    ProjectValidationProposal, ProposedValidationCheck, SourceBoundLogicLedger,
    ValidationCheckKind, ValidationRequirement, WorkbenchAuditDisposition,
    WorkbenchDefinitionDraft, WorkbenchError, WorkbenchEvidenceClass, WorkbenchEvidenceQueryResult,
    WorkbenchFailureObservationDraft, WorkbenchStatus, admit_validation_plan,
    select_coding_context_route,
};
use local_ai_core::{
    FailureObservationId, GoalId, PlanId, PlanNodeId, Sha256Digest, TaskId, WorkbenchId,
};
use local_ai_store::EvidenceStore;
use std::collections::BTreeSet;
use tempfile::TempDir;

fn digest(label: &str) -> Sha256Digest {
    Sha256Digest::hash(label.as_bytes())
}

fn definition() -> WorkbenchDefinitionDraft {
    WorkbenchDefinitionDraft {
        workbench_id: WorkbenchId::new(),
        task_id: TaskId::new(),
        goal_id: GoalId::new(),
        goal_integrity_sha256: digest("goal"),
        plan_id: PlanId::new(),
        plan_revision: 1,
        plan_integrity_sha256: digest("plan"),
        node_id: PlanNodeId::new(),
        node_attempt_count: 1,
        node_label: "implement-workflow".to_owned(),
        workspace_revision: "source-snapshot-1".to_owned(),
        source_snapshot_sha256: digest("source"),
        owner_approval_sha256: digest("owner-approval"),
        material_scope_sha256: digest("scope"),
        architecture_sha256: digest("architecture"),
        dependencies_sha256: digest("dependencies"),
        acceptance_sha256: digest("acceptance"),
        verifier_identity_sha256: digest("verifier-v1"),
        created_at_ms: 1,
    }
}

fn workbench() -> (TempDir, PersistentWorkbench) {
    let temp = tempfile::Builder::new()
        .prefix("local-ai-workbench-")
        .tempdir()
        .expect("create private test parent");
    let workbench = PersistentWorkbench::create(temp.path().join("state"), definition())
        .expect("create workbench");
    (temp, workbench)
}

#[test]
fn causal_failure_history_does_not_exhaust_after_three_observations() {
    let (temp, mut workbench) = workbench();
    workbench.start(2).expect("start");
    let candidate = digest("candidate-1");
    let mut parent = None;
    for ordinal in 1..=12 {
        let observation = workbench
            .observe_failure(WorkbenchFailureObservationDraft {
                observation_id: FailureObservationId::new(),
                parent_observation_id: parent,
                relation: if parent.is_none() {
                    FailureRelation::Independent
                } else {
                    FailureRelation::SameCause
                },
                candidate_revision_sha256: candidate,
                route_label: format!("route-{ordinal}"),
                diagnosis: format!("retained diagnosis {ordinal}"),
                evidence_sha256: digest(&format!("failure-evidence-{ordinal}")),
                discriminating_check_sha256: None,
                observed_at_ms: 2 + ordinal,
            })
            .expect("ordinary failure remains recoverable");
        parent = Some(observation.observation_id);
        assert_eq!(
            observation.ordinal,
            u64::try_from(ordinal).expect("positive ordinal")
        );
        assert_eq!(workbench.status(), WorkbenchStatus::Working);
    }

    let view = workbench.model_view();
    assert_eq!(view.failures.len(), 12);
    assert_eq!(view.failures[0].label, "observation-1");
    assert_eq!(
        view.failures[11].parent_label.as_deref(),
        Some("observation-11")
    );

    let encoded = serde_json::to_string(&view).expect("serialize model view");
    assert!(!encoded.contains(&candidate.to_hex()));
    assert!(!encoded.contains(&workbench.definition().workbench_id.to_string()));
    assert!(!encoded.contains(&parent.expect("last observation").to_string()));
    assert!(encoded.contains("observation-12"));

    workbench.integrity_check().expect("live integrity");
    drop(workbench);
    let reopened = PersistentWorkbench::open(temp.path().join("state")).expect("reopen");
    reopened.integrity_check().expect("replayed integrity");
    assert_eq!(reopened.model_view(), view);
}

#[test]
fn unknown_failure_requires_a_discriminating_check() {
    let (_temp, mut workbench) = workbench();
    workbench.start(2).expect("start");
    let first = workbench
        .observe_failure(WorkbenchFailureObservationDraft {
            observation_id: FailureObservationId::new(),
            parent_observation_id: None,
            relation: FailureRelation::Independent,
            candidate_revision_sha256: digest("candidate"),
            route_label: "initial".to_owned(),
            diagnosis: "build failed".to_owned(),
            evidence_sha256: digest("build-log"),
            discriminating_check_sha256: None,
            observed_at_ms: 3,
        })
        .expect("first observation");

    let rejected = workbench.observe_failure(WorkbenchFailureObservationDraft {
        observation_id: FailureObservationId::new(),
        parent_observation_id: Some(first.observation_id),
        relation: FailureRelation::Unknown,
        candidate_revision_sha256: digest("candidate"),
        route_label: "ambiguous".to_owned(),
        diagnosis: "cause is not yet distinguished".to_owned(),
        evidence_sha256: digest("ambiguous-log"),
        discriminating_check_sha256: None,
        observed_at_ms: 4,
    });
    assert!(matches!(
        rejected,
        Err(WorkbenchError::DiscriminatingCheckRequired)
    ));

    workbench
        .observe_failure(WorkbenchFailureObservationDraft {
            observation_id: FailureObservationId::new(),
            parent_observation_id: Some(first.observation_id),
            relation: FailureRelation::Unknown,
            candidate_revision_sha256: digest("candidate"),
            route_label: "ambiguous-with-check".to_owned(),
            diagnosis: "test both candidate causes".to_owned(),
            evidence_sha256: digest("ambiguous-log"),
            discriminating_check_sha256: Some(digest("discriminating-check")),
            observed_at_ms: 5,
        })
        .expect("bounded discriminating check");
}

#[test]
#[allow(clippy::too_many_lines)] // One lifecycle proves final promotion and restart replay.
fn exact_candidate_gets_one_audit_and_unchanged_verifier() {
    let (_temp, mut workbench) = workbench();
    let verifier = workbench.definition().verifier_identity_sha256;
    workbench.start(2).expect("start");

    let first = digest("candidate-first");
    workbench
        .submit(
            first,
            digest("requirements-1"),
            digest("diff-1"),
            digest("unresolved-1"),
            digest("checks-1"),
            3,
        )
        .expect("freeze first candidate");
    workbench
        .settle_qualification(first, true, digest("qualification-1"), 4)
        .expect("qualify first candidate");
    workbench
        .settle_audit(
            first,
            WorkbenchAuditDisposition::RepairRequired,
            digest("audit-1"),
            5,
        )
        .expect("one audit generation");
    assert_eq!(workbench.status(), WorkbenchStatus::Working);

    let second = digest("candidate-second");
    workbench
        .submit(
            second,
            digest("requirements-2"),
            digest("diff-2"),
            digest("unresolved-2"),
            digest("checks-2"),
            6,
        )
        .expect("freeze repaired candidate");
    workbench
        .settle_qualification(second, true, digest("qualification-2"), 7)
        .expect("qualify repaired candidate");
    workbench
        .settle_audit(
            second,
            WorkbenchAuditDisposition::NoIssueFound,
            digest("audit-2"),
            8,
        )
        .expect("audit repaired candidate");

    let duplicate = workbench.settle_audit(
        second,
        WorkbenchAuditDisposition::NoIssueFound,
        digest("forbidden-second-audit"),
        9,
    );
    assert!(matches!(
        duplicate,
        Err(WorkbenchError::AuditAlreadyGenerated)
    ));

    let changed_verifier = workbench.settle_verification(
        second,
        digest("different-verifier"),
        true,
        digest("verification"),
        10,
    );
    assert!(matches!(
        changed_verifier,
        Err(WorkbenchError::CandidateChanged)
    ));

    workbench
        .settle_verification(second, verifier, true, digest("verification"), 11)
        .expect("unchanged verifier accepts");
    assert_eq!(workbench.status(), WorkbenchStatus::AwaitingOwnerPromotion);
    workbench
        .record_owner_promotion(digest("fresh-owner-promotion"), second, 12)
        .expect("owner records promotion");
    assert_eq!(workbench.status(), WorkbenchStatus::Completed);
    assert_eq!(
        workbench.promotion_pin().expect("promotion pin"),
        local_ai_controller::WorkbenchPromotionPin {
            owner_approval_sha256: digest("fresh-owner-promotion"),
            promoted_artifact_sha256: second,
            occurred_at_ms: 12,
        }
    );
    workbench
        .record_owner_promotion(digest("fresh-owner-promotion"), second, 12)
        .expect("exact owner promotion replay");
    assert!(matches!(
        workbench.record_owner_promotion(digest("changed-owner-promotion"), second, 12),
        Err(WorkbenchError::StaleRevision)
    ));
    let root = workbench.root().to_path_buf();
    drop(workbench);
    let mut reopened = PersistentWorkbench::open(root).expect("reopen promoted workbench");
    assert_eq!(reopened.status(), WorkbenchStatus::Completed);
    assert_eq!(
        reopened.promotion_pin().expect("replayed promotion pin"),
        local_ai_controller::WorkbenchPromotionPin {
            owner_approval_sha256: digest("fresh-owner-promotion"),
            promoted_artifact_sha256: second,
            occurred_at_ms: 12,
        }
    );
    reopened
        .record_owner_promotion(digest("fresh-owner-promotion"), second, 12)
        .expect("reopened exact promotion replay");
}

#[test]
fn evidence_is_non_authorizing_and_missing_evidence_is_typed_unknown() {
    let (_temp, mut workbench) = workbench();
    assert!(matches!(
        workbench.query_evidence(Some(WorkbenchEvidenceClass::Research)),
        WorkbenchEvidenceQueryResult::Unknown { .. }
    ));
    workbench
        .record_evidence(
            WorkbenchEvidenceClass::Research,
            "primary-source-comparison",
            digest("research"),
            2,
        )
        .expect("record evidence");
    let WorkbenchEvidenceQueryResult::Found { records } =
        workbench.query_evidence(Some(WorkbenchEvidenceClass::Research))
    else {
        panic!("research evidence should be found");
    };
    assert_eq!(records.len(), 1);
    assert!(!records[0].grants_authority);
}

#[test]
fn context_is_direct_then_atomic_then_sliced_only_when_needed() {
    let policy = CodingContextRoutePolicy::default();
    assert_eq!(
        select_coding_context_route(
            CodingChangeProfile {
                changed_files: 1,
                changed_bytes: 4_096,
                connected: true,
                syntax_supported: true,
            },
            policy,
        )
        .expect("direct route"),
        CodingContextRoute::Direct
    );
    assert_eq!(
        select_coding_context_route(
            CodingChangeProfile {
                changed_files: 8,
                changed_bytes: 128 * 1_024,
                connected: true,
                syntax_supported: true,
            },
            policy,
        )
        .expect("atomic route"),
        CodingContextRoute::AtomicBatch
    );
    assert_eq!(
        select_coding_context_route(
            CodingChangeProfile {
                changed_files: 32,
                changed_bytes: 512 * 1_024,
                connected: true,
                syntax_supported: true,
            },
            policy,
        )
        .expect("sliced route"),
        CodingContextRoute::Sliced
    );
    assert!(matches!(
        select_coding_context_route(
            CodingChangeProfile {
                changed_files: 32,
                changed_bytes: 512 * 1_024,
                connected: true,
                syntax_supported: false,
            },
            policy,
        ),
        Err(WorkbenchError::UnsupportedSlicedContext)
    ));
}

#[test]
fn temporary_logic_notes_are_source_bound_and_chained() {
    let mut ledger = SourceBoundLogicLedger::default();
    let candidate = digest("candidate");
    let source = digest("source");
    let first = ledger
        .append(candidate, source, "slice-1", "parses and validates input")
        .expect("first note");
    let second = ledger
        .append(candidate, source, "slice-2", "calls the bounded executor")
        .expect("overlapping continuation note");
    assert_eq!(second.previous_note_sha256, Some(first.note_sha256));
    assert!(matches!(
        ledger.append(
            candidate,
            digest("mutated-source"),
            "slice-3",
            "stale continuation"
        ),
        Err(WorkbenchError::StaleSourceLogicNote)
    ));
}

fn validation_fixture() -> (
    ProjectValidationProposal,
    Vec<ValidationRequirement>,
    BTreeSet<String>,
) {
    let requirements = vec![
        ValidationRequirement {
            label: "connected-code".to_owned(),
            affected_paths: vec!["src/lib.rs".to_owned(), "tests/integration.rs".to_owned()],
            connected_integration_required: true,
        },
        ValidationRequirement {
            label: "documentation".to_owned(),
            affected_paths: vec!["README.md".to_owned()],
            connected_integration_required: false,
        },
    ];
    let proposal = ProjectValidationProposal {
        checks: vec![
            ProposedValidationCheck {
                label: "typecheck".to_owned(),
                kind: ValidationCheckKind::Typecheck,
                authorized_check_key: "cargo-check".to_owned(),
                covers_requirements: vec!["connected-code".to_owned()],
                exercised_paths: vec!["src/lib.rs".to_owned()],
            },
            ProposedValidationCheck {
                label: "integration".to_owned(),
                kind: ValidationCheckKind::Integration,
                authorized_check_key: "cargo-test".to_owned(),
                covers_requirements: vec!["connected-code".to_owned()],
                exercised_paths: vec!["src/lib.rs".to_owned(), "tests/integration.rs".to_owned()],
            },
            ProposedValidationCheck {
                label: "final-verifier".to_owned(),
                kind: ValidationCheckKind::FinalVerifier,
                authorized_check_key: "project-verifier".to_owned(),
                covers_requirements: vec!["connected-code".to_owned(), "documentation".to_owned()],
                exercised_paths: vec!["src/lib.rs".to_owned(), "README.md".to_owned()],
            },
        ],
        final_verifier_key: "project-verifier".to_owned(),
        rationale: "compile, exercise connected behavior, then verify the exact candidate"
            .to_owned(),
    };
    let authorized = ["cargo-check", "cargo-test", "project-verifier"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    (proposal, requirements, authorized)
}

#[test]
fn model_validation_plan_is_admitted_only_with_coverage_and_final_verifier() {
    let (proposal, requirements, authorized) = validation_fixture();
    let admitted = admit_validation_plan(proposal.clone(), &requirements, &authorized)
        .expect("covered authorized plan");
    assert_ne!(admitted.coverage_sha256, Sha256Digest::from_bytes([0; 32]));

    let mut missing_integration = proposal.clone();
    missing_integration
        .checks
        .retain(|check| check.label != "integration");
    missing_integration
        .checks
        .iter_mut()
        .find(|check| check.kind == ValidationCheckKind::FinalVerifier)
        .expect("final verifier")
        .exercised_paths = vec!["README.md".to_owned()];
    assert!(matches!(
        admit_validation_plan(missing_integration, &requirements, &authorized),
        Err(WorkbenchError::IncompleteValidationCoverage)
    ));

    let mut missing_verifier = proposal.clone();
    missing_verifier
        .checks
        .retain(|check| check.kind != ValidationCheckKind::FinalVerifier);
    assert!(matches!(
        admit_validation_plan(missing_verifier, &requirements, &authorized),
        Err(WorkbenchError::IncompleteValidationCoverage)
    ));

    let mut invented_command = proposal;
    invented_command.checks[0].authorized_check_key = "model-authored-shell".to_owned();
    assert!(matches!(
        admit_validation_plan(invented_command, &requirements, &authorized),
        Err(WorkbenchError::UnauthorizedValidationCheck)
    ));
}

#[test]
fn model_roles_require_local_evidence_and_dispatch_sequentially() {
    let root = TempDir::new().expect("role evidence root");
    let evidence = EvidenceStore::open(root.path()).expect("role evidence");
    let main_evidence = evidence
        .put_bytes(b"main local qualification")
        .expect("main evidence")
        .sha256;
    let research_evidence = evidence
        .put_bytes(b"research local qualification")
        .expect("research evidence")
        .sha256;
    let main = ModelRoleAdmission {
        role: ModelPortfolioRole::MainWorker,
        model_label: "main-worker".to_owned(),
        artifact_sha256: digest("main-artifact"),
        runtime_sha256: digest("main-runtime"),
        qualification_evidence_sha256: main_evidence,
        same_machine: true,
        hosted_fallback: false,
        passed: true,
    };
    let research = ModelRoleAdmission {
        role: ModelPortfolioRole::Research,
        model_label: "research-model".to_owned(),
        artifact_sha256: digest("research-artifact"),
        runtime_sha256: digest("research-runtime"),
        qualification_evidence_sha256: research_evidence,
        same_machine: true,
        hosted_fallback: false,
        passed: true,
    };
    let mut roles = ModelRoleRegistry::default();
    roles.admit(main, &evidence).expect("admit main model");
    roles
        .admit(research, &evidence)
        .expect("admit research model");
    assert_eq!(
        roles
            .dispatch(ModelPortfolioRole::MainWorker)
            .expect("dispatch main")
            .role,
        ModelPortfolioRole::MainWorker
    );
    assert!(matches!(
        roles.dispatch(ModelPortfolioRole::Research),
        Err(WorkbenchError::ConcurrentModelAssignment)
    ));
    roles
        .settle(ModelPortfolioRole::MainWorker)
        .expect("settle main");
    assert_eq!(
        roles
            .dispatch(ModelPortfolioRole::Research)
            .expect("dispatch research after main")
            .role,
        ModelPortfolioRole::Research
    );

    let mut rejected = ModelRoleRegistry::default();
    assert!(matches!(
        rejected.admit(
            ModelRoleAdmission {
                role: ModelPortfolioRole::Fallback,
                model_label: "hosted".to_owned(),
                artifact_sha256: digest("hosted-artifact"),
                runtime_sha256: digest("hosted-runtime"),
                qualification_evidence_sha256: digest("hosted-evidence"),
                same_machine: false,
                hosted_fallback: true,
                passed: true,
            },
            &evidence,
        ),
        Err(WorkbenchError::ModelRoleNotQualified)
    ));
    assert!(matches!(
        rejected.admit(
            ModelRoleAdmission {
                role: ModelPortfolioRole::Fallback,
                model_label: "unretained-local-result".to_owned(),
                artifact_sha256: digest("local-artifact"),
                runtime_sha256: digest("local-runtime"),
                qualification_evidence_sha256: digest("missing-evidence"),
                same_machine: true,
                hosted_fallback: false,
                passed: true,
            },
            &evidence,
        ),
        Err(WorkbenchError::ModelRoleNotQualified)
    ));
}

#[test]
fn candidate_root_validation_requires_explicit_root_coverage_and_rejects_escape_paths() {
    let (mut proposal, mut requirements, authorized) = validation_fixture();
    requirements[0].affected_paths = vec![".".into()];
    for check in &mut proposal.checks {
        check.exercised_paths.push(".".into());
    }
    admit_validation_plan(proposal.clone(), &requirements, &authorized).unwrap();
    let mut partial = proposal.clone();
    for check in &mut partial.checks {
        check.exercised_paths.retain(|path| path != ".");
    }
    assert!(matches!(
        admit_validation_plan(partial, &requirements, &authorized),
        Err(WorkbenchError::IncompleteValidationCoverage)
    ));
    for invalid in ["../outside", "./src", "src/../outside", "/outside"] {
        let mut invalid_proposal = proposal.clone();
        invalid_proposal.checks[0]
            .exercised_paths
            .push(invalid.into());
        assert!(admit_validation_plan(invalid_proposal, &requirements, &authorized).is_err());
    }
}
