use local_ai_controller::{
    CodingStepDisplayStatus, CompactCodingPlan, CompactCodingPlanError, CompactCodingPlanFacts,
    CompactCodingPlanStepDraft, CompactPlanActionEffect, CompactPlanArtifactState,
    CompactPlanCheckObservation, CompactPlanStepPhase, CompactPlanVerificationStatus,
    CompactPlanWorkerStatus, MAX_CODING_HANDOFF_NOTE_BYTES, MAX_COMPACT_PLAN_OBJECTIVE_BYTES,
    MAX_COMPACT_PLAN_VIEW_BYTES, StrategicPlanStageDraft, StrategicPlanStagePhase,
};
use local_ai_core::Sha256Digest;
use std::collections::BTreeMap;

fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::hash(value.as_bytes())
}

fn facts(revision: &str, artifacts: &[(&str, &str)]) -> CompactCodingPlanFacts {
    CompactCodingPlanFacts {
        workspace_revision: digest(revision),
        artifacts: artifacts
            .iter()
            .map(|(path, content)| ((*path).to_owned(), digest(content)))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn drafts() -> Vec<CompactCodingPlanStepDraft> {
    vec![
        CompactCodingPlanStepDraft {
            stable_id: "implement_core".to_owned(),
            objective: "Implement the bounded core behavior".to_owned(),
            expected_artifacts: vec!["src/lib.py".to_owned(), "src/helper.py".to_owned()],
            tool_route: vec!["draft.append".to_owned()],
        },
        CompactCodingPlanStepDraft {
            stable_id: "add_tests".to_owned(),
            objective: "Add deterministic integration coverage".to_owned(),
            expected_artifacts: vec!["tests/test_lib.py".to_owned()],
            tool_route: vec!["draft.append".to_owned(), "process.run".to_owned()],
        },
    ]
}

fn strategy() -> Vec<StrategicPlanStageDraft> {
    vec![
        StrategicPlanStageDraft {
            stable_id: "understand".into(),
            objective: "Understand the required behavior".into(),
            acceptance_criterion: "Inputs and required outputs are grounded in evidence".into(),
        },
        StrategicPlanStageDraft {
            stable_id: "deliver".into(),
            objective: "Implement and independently verify the project".into(),
            acceptance_criterion: "All requested commands and verification checks pass".into(),
        },
    ]
}

#[test]
fn owner_monitored_stale_stage_reports_current_identity_without_progress_enforcement() {
    let mut plan = CompactCodingPlan::new(digest("owner stage diagnostic"));
    plan.set_strategy(strategy(), "understand".into()).unwrap();
    // No execution plan or evidence is required for the owner's declaration.
    plan.advance_strategy_owner_monitored("understand", "deliver")
        .unwrap();
    let retained = plan.clone();
    let error = plan
        .advance_strategy_owner_monitored("understand", "deliver")
        .unwrap_err();
    assert!(error.to_string().contains("deliver"));
    assert!(error.to_string().contains("understand"));
    assert!(!error.to_string().contains("execution window"));
    assert_eq!(plan, retained);
    assert!(plan.steps.is_empty());
    assert!(plan.last_verification.is_none());
}

#[test]
fn owner_monitored_plan_records_declarations_without_fabricating_verification() {
    let initial = facts("initial", &[]);
    let mut plan = CompactCodingPlan::new(digest("owner monitored task"));
    plan.set_strategy(strategy(), "understand".into()).unwrap();
    assert!(plan.advance_strategy("understand", "deliver").is_err());
    plan.advance_strategy_owner_monitored("understand", "deliver")
        .unwrap();
    plan.set_plan(
        drafts(),
        "implement_core".into(),
        "implement".into(),
        &initial,
    )
    .unwrap();
    assert!(
        plan.update_step_with_controller_action(
            "implement_core",
            CompactPlanStepPhase::Completed,
            None,
            None,
            None,
            &initial
        )
        .is_err()
    );
    plan.update_step_owner_monitored(
        "implement_core",
        CompactPlanStepPhase::Completed,
        Some("add_tests"),
        None,
        None,
        &initial,
    )
    .unwrap();
    plan.update_step_owner_monitored(
        "implement_core",
        CompactPlanStepPhase::InProgress,
        None,
        None,
        None,
        &initial,
    )
    .unwrap();
    assert!(plan.last_verification.is_none());
    assert!(plan.steps.iter().all(|step| !step.action_observed
        && !step.mutation_observed
        && step.passed_checks.is_empty()));
    assert!(
        plan.update_step_owner_monitored(
            "absent",
            CompactPlanStepPhase::Completed,
            None,
            None,
            None,
            &initial
        )
        .is_err()
    );
    plan.view(&initial).unwrap();
}

#[test]
fn owner_monitored_plan_keeps_omitted_routes_optional_across_restore() {
    let initial=facts("optional owner plan",&[]);
    let mut steps=drafts();
    for step in &mut steps {step.tool_route.clear();}
    let mut plan=CompactCodingPlan::new(digest("optional route owner task"));
    let original=plan.clone();
    assert!(matches!(plan.set_plan(steps.clone(),"implement_core".into(),"implement".into(),&initial),
        Err(CompactCodingPlanError::ToolRouteRequired)));
    assert_eq!(plan,original);
    plan.set_plan_owner_monitored(steps,"implement_core".into(),"implement".into(),&initial).unwrap();
    assert!(plan.steps.iter().all(|step|step.tool_route.is_empty()));
    let mut restored=CompactCodingPlan::from_json(&plan.to_json().unwrap()).unwrap();
    assert_eq!(restored,plan);
    restored.update_step_owner_monitored("implement_core",CompactPlanStepPhase::Completed,
        Some("add_tests"),None,None,&initial).unwrap();
    assert!(restored.last_verification.is_none());
    assert!(restored.steps.iter().all(|step|!step.action_observed && step.passed_checks.is_empty()));
    let mut malformed=drafts();malformed[0].tool_route=vec![String::new()];
    let unchanged=restored.clone();
    assert!(restored.set_plan_owner_monitored(malformed,"implement_core".into(),"implement".into(),&initial).is_err());
    assert_eq!(restored,unchanged);
}

#[test]
#[allow(clippy::too_many_lines)]
fn final_stage_review_requires_settled_phases_and_present_outputs() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_strategy(strategy(), "understand".into()).unwrap();
    let check = || CompactCodingPlanStepDraft {
        stable_id: "check".into(),
        objective: "Inspect required evidence".into(),
        expected_artifacts: Vec::new(),
        tool_route: vec!["file.read".into()],
    };
    plan.set_plan(vec![check()], "check".into(), "inspect".into(), &initial)
        .unwrap();
    plan.record_action("file.read", "passed", CompactPlanActionEffect::Inspection)
        .unwrap();
    plan.update_step_with_controller_action(
        "check",
        CompactPlanStepPhase::Completed,
        None,
        None,
        None,
        &initial,
    )
    .unwrap();
    assert!(!plan.final_stage_ready_for_review(&initial));
    plan.advance_strategy("understand", "deliver").unwrap();
    let mut implement = check();
    implement.stable_id = "implement".into();
    implement.expected_artifacts = vec!["src/lib.py".into()];
    plan.set_plan(
        vec![implement, check()],
        "implement".into(),
        "write output".into(),
        &initial,
    )
    .unwrap();
    let built = facts("r1", &[("src/lib.py", "implementation")]);
    // Artifact-derived display state alone cannot finish an open step.
    assert!(!plan.final_stage_ready_for_review(&built));
    plan.record_action("file.replace", "passed", CompactPlanActionEffect::Mutation)
        .unwrap();
    plan.update_step_with_controller_action(
        "implement",
        CompactPlanStepPhase::Implemented,
        None,
        None,
        None,
        &built,
    )
    .unwrap();
    assert!(!plan.final_stage_ready_for_review(&built));
    plan.record_action("process.run", "passed", CompactPlanActionEffect::Check)
        .unwrap();
    plan.update_step_with_controller_action(
        "check",
        CompactPlanStepPhase::Completed,
        None,
        None,
        None,
        &built,
    )
    .unwrap();
    assert!(plan.final_stage_ready_for_review(&built));
    assert!(!plan.final_stage_ready_for_review(&initial));
    assert_eq!(
        plan.view(&built).unwrap().steps[0].status,
        CodingStepDisplayStatus::ImplementedUnverified
    );
    let restored = CompactCodingPlan::from_json(&plan.to_json().unwrap()).unwrap();
    assert!(restored.final_stage_ready_for_review(&built));
    let revision_before_reopen = plan.revision;
    assert!(plan.reopen_final_review_step(&built).unwrap());
    assert_eq!(plan.revision, revision_before_reopen + 1);
    assert!(!plan.final_stage_ready_for_review(&built));
    assert_eq!(plan.steps[0].phase, CompactPlanStepPhase::Implemented);
    assert_eq!(plan.steps[1].phase, CompactPlanStepPhase::InProgress);
    assert!(matches!(
        plan.update_step_with_controller_action(
            "check",
            CompactPlanStepPhase::Completed,
            None,
            None,
            None,
            &built
        ),
        Err(CompactCodingPlanError::CompletionEvidenceMissing)
    ));
    let reopened_state = plan.clone();
    assert!(!plan.reopen_final_review_step(&built).unwrap());
    assert_eq!(plan, reopened_state);
    plan.record_action(
        "process.run",
        "passed repaired check",
        CompactPlanActionEffect::Check,
    )
    .unwrap();
    plan.update_step_with_controller_action(
        "check",
        CompactPlanStepPhase::Completed,
        None,
        None,
        None,
        &built,
    )
    .unwrap();
    assert!(plan.final_stage_ready_for_review(&built));
}

#[test]
fn strategy_precedes_the_execution_window_and_survives_the_same_seal() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_strategy(strategy(), "understand".into())
        .expect("set strategic plan");
    assert!(plan.steps.is_empty());
    assert_eq!(
        plan.active_strategic_stage_id.as_deref(),
        Some("understand")
    );
    plan.set_plan(
        drafts(),
        "implement_core".into(),
        "inspect the task evidence".into(),
        &initial,
    )
    .expect("set execution window");
    assert_eq!(
        plan.execution_strategic_stage_id.as_deref(),
        Some("understand")
    );
    let restored = CompactCodingPlan::from_json(&plan.to_json().expect("serialize"))
        .expect("restore hierarchical plan");
    assert_eq!(restored, plan);
    let view = plan.view(&initial).expect("model view");
    assert_eq!(
        view.strategy.expect("strategy view").active_stage_id,
        "understand"
    );
}

#[test]
fn one_coarse_execution_step_can_settle_a_small_strategic_stage() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_strategy(strategy(), "understand".into())
        .expect("set strategic plan");
    plan.set_plan(
        vec![CompactCodingPlanStepDraft {
            stable_id: "inspect_seed".into(),
            objective: "Inspect all related seed evidence".into(),
            expected_artifacts: Vec::new(),
            tool_route: vec!["file.read".into(), "file.list".into()],
        }],
        "inspect_seed".into(),
        "inspect the related seed evidence".into(),
        &initial,
    )
    .expect("set one-step execution window");
    plan.record_action(
        "file.list",
        "passed: seed inspected",
        CompactPlanActionEffect::Inspection,
    )
    .expect("record inspection");
    plan.update_step_with_controller_action(
        "inspect_seed",
        CompactPlanStepPhase::Completed,
        None,
        None,
        None,
        &initial,
    )
    .expect("controller settles one-step execution window without a model-authored next action");
    assert!(plan.execution_window_settled());
    assert_eq!(plan.next_action.as_deref(), Some("none"));
}

#[test]
fn distinct_passed_checks_survive_serial_turns_without_duplicate_growth() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_plan(
        vec![CompactCodingPlanStepDraft {
            stable_id: "run_checks".into(),
            objective: "Run validate replay and audit".into(),
            expected_artifacts: Vec::new(),
            tool_route: vec!["run".into()],
        }],
        "run_checks".into(),
        "Run all required checks".into(),
        &initial,
    )
    .expect("set check step");

    for name in ["validate", "replay", "audit"] {
        plan.record_action_with_check(
            "process.run",
            &format!("passed: {name}"),
            CompactPlanActionEffect::Check,
            Some(CompactPlanCheckObservation {
                identity_sha256: digest(name),
                label: format!("python [\"-m\",\"lease_ledger.{name}\"]"),
                passed: true,
            }),
            false,
        )
        .expect("record distinct passed check");
    }
    let active = &plan.steps[0];
    assert_eq!(active.passed_checks.len(), 3);
    assert!(
        active
            .passed_checks
            .iter()
            .any(|check| check.label.contains("validate"))
    );
    assert!(
        active
            .passed_checks
            .iter()
            .any(|check| check.label.contains("replay"))
    );
    assert!(
        active
            .passed_checks
            .iter()
            .any(|check| check.label.contains("audit"))
    );

    plan.record_action_with_check(
        "process.run",
        "passed: replay again",
        CompactPlanActionEffect::Check,
        Some(CompactPlanCheckObservation {
            identity_sha256: digest("replay"),
            label: "python [\"-m\",\"lease_ledger.replay\"]".into(),
            passed: true,
        }),
        false,
    )
    .expect("refresh same check");
    assert_eq!(plan.steps[0].passed_checks.len(), 3);
    assert_eq!(
        plan.steps[0]
            .passed_checks
            .last()
            .expect("latest check")
            .result,
        "passed: replay again"
    );
    assert_eq!(
        CompactCodingPlan::from_json(&plan.to_json().expect("serialize check ledger"))
            .expect("restore check ledger"),
        plan
    );
}

#[test]
fn failed_repeat_and_later_source_mutation_invalidate_passed_checks() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_plan(
        vec![CompactCodingPlanStepDraft {
            stable_id: "verify".into(),
            objective: "Verify the implementation".into(),
            expected_artifacts: vec!["src/lib.py".into()],
            tool_route: vec!["run".into()],
        }],
        "verify".into(),
        "Run verification".into(),
        &initial,
    )
    .expect("set verification step");
    let observation = CompactPlanCheckObservation {
        identity_sha256: digest("test"),
        label: "cargo [\"test\"]".into(),
        passed: true,
    };
    plan.record_action_with_check(
        "process.run",
        "passed: tests",
        CompactPlanActionEffect::Check,
        Some(observation.clone()),
        false,
    )
    .expect("record pass");
    plan.record_action_with_check(
        "process.run",
        "failed: tests",
        CompactPlanActionEffect::Check,
        Some(CompactPlanCheckObservation {
            passed: false,
            ..observation.clone()
        }),
        false,
    )
    .expect("record failed repeat");
    assert!(plan.steps[0].passed_checks.is_empty());

    plan.record_action_with_check(
        "process.run",
        "passed: tests",
        CompactPlanActionEffect::Check,
        Some(observation),
        false,
    )
    .expect("restore pass");
    plan.record_action_with_check(
        "file.edit",
        "passed: source changed",
        CompactPlanActionEffect::Mutation,
        None,
        true,
    )
    .expect("record invalidating source mutation");
    assert!(plan.steps[0].passed_checks.is_empty());
}

#[test]
fn execution_step_ids_may_reuse_strategy_stage_ids_in_their_separate_namespace() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_strategy(strategy(), "understand".into())
        .expect("set strategic plan");
    plan.set_plan(
        vec![CompactCodingPlanStepDraft {
            stable_id: "deliver".into(),
            objective: "Implement work belonging to the active strategic stage".into(),
            expected_artifacts: vec!["src/lib.py".into()],
            tool_route: vec!["draft.append".into()],
        }],
        "deliver".into(),
        "implement the active stage".into(),
        &initial,
    )
    .expect("strategy and execution IDs occupy separate namespaces");
    assert_eq!(
        plan.active_strategic_stage_id.as_deref(),
        Some("understand")
    );
    assert_eq!(plan.active_step_id.as_deref(), Some("deliver"));
}

#[test]
fn read_only_step_completion_requires_a_settled_action_not_a_mutation() {
    let initial = facts(
        "r0",
        &[("TASK.md", "task"), ("fixtures/sample.jsonl", "row")],
    );
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_strategy(strategy(), "understand".into())
        .expect("set strategic plan");
    plan.set_plan(
        vec![
            CompactCodingPlanStepDraft {
                stable_id: "inspect".into(),
                objective: "Read the task and sample fixture".into(),
                expected_artifacts: vec!["TASK.md".into(), "fixtures/sample.jsonl".into()],
                tool_route: vec!["file.read".into()],
            },
            CompactCodingPlanStepDraft {
                stable_id: "implement".into(),
                objective: "Implement the requested package".into(),
                expected_artifacts: vec!["src/lib.py".into()],
                tool_route: vec!["draft.append".into()],
            },
        ],
        "inspect".into(),
        "read TASK.md and the fixture".into(),
        &initial,
    )
    .expect("set execution window");
    assert!(matches!(
        plan.update_step(
            "inspect",
            CompactPlanStepPhase::Completed,
            Some("implement"),
            "implement the package",
            None,
            &initial,
        ),
        Err(CompactCodingPlanError::CompletionEvidenceMissing)
    ));
    plan.record_action(
        "file.read fixtures/sample.jsonl",
        "passed: filesystem tool completed",
        CompactPlanActionEffect::Inspection,
    )
    .expect("record inspection");
    plan.update_step_with_controller_action(
        "inspect",
        CompactPlanStepPhase::Completed,
        Some("implement"),
        None,
        None,
        &initial,
    )
    .expect("complete read-only step with controller-derived next action");
    let view = plan.view(&initial).expect("view");
    assert_eq!(view.steps[0].status, CodingStepDisplayStatus::Completed);
    assert_eq!(view.active_step_id.as_deref(), Some("implement"));
    assert_eq!(
        plan.next_action.as_deref(),
        Some("Implement the requested package")
    );
}

#[test]
fn settled_execution_window_is_the_only_route_to_the_next_strategic_stage() {
    let initial = facts("r0", &[("TASK.md", "task")]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_strategy(strategy(), "understand".into())
        .expect("set strategy");
    plan.set_plan(
        vec![
            CompactCodingPlanStepDraft {
                stable_id: "read_task".into(),
                objective: "Read the task".into(),
                expected_artifacts: vec!["TASK.md".into()],
                tool_route: vec!["file.read".into()],
            },
            CompactCodingPlanStepDraft {
                stable_id: "map_requirements".into(),
                objective: "Map the required behavior".into(),
                expected_artifacts: vec![],
                tool_route: vec!["project.context".into()],
            },
        ],
        "read_task".into(),
        "read TASK.md".into(),
        &initial,
    )
    .expect("set execution window");
    assert!(matches!(
        plan.advance_strategy("understand", "deliver"),
        Err(CompactCodingPlanError::StrategicAdvanceNotReady)
    ));
    plan.record_action(
        "file.read TASK.md",
        "passed",
        CompactPlanActionEffect::Inspection,
    )
    .expect("record read");
    plan.update_step(
        "read_task",
        CompactPlanStepPhase::Completed,
        Some("map_requirements"),
        "map the required behavior",
        None,
        &initial,
    )
    .expect("complete first step");
    plan.record_action(
        "project.context",
        "passed",
        CompactPlanActionEffect::Inspection,
    )
    .expect("record context");
    plan.update_step(
        "map_requirements",
        CompactPlanStepPhase::Completed,
        None,
        "none",
        None,
        &initial,
    )
    .expect("settle execution window");
    assert!(plan.execution_window_settled());
    assert!(plan.has_pending_strategic_stage());
    plan.advance_strategy("understand", "deliver")
        .expect("advance strategy");
    assert!(plan.steps.is_empty());
    assert_eq!(plan.active_strategic_stage_id.as_deref(), Some("deliver"));
    assert_eq!(plan.execution_strategic_stage_id, None);
    assert_eq!(
        plan.strategic_stages[0].phase,
        StrategicPlanStagePhase::Completed
    );
}

#[test]
fn oversized_objective_reports_the_exact_visible_bound() {
    let task = digest("task");
    let initial = facts("r0", &[]);
    let mut invalid = drafts();
    invalid[0].objective = "x".repeat(MAX_COMPACT_PLAN_OBJECTIVE_BYTES + 1);
    let error = CompactCodingPlan::new(task)
        .set_plan(
            invalid,
            "implement_core".to_owned(),
            "edit src/lib.py".to_owned(),
            &initial,
        )
        .expect_err("oversized objective must fail");
    let detail = error.to_string();
    match error {
        CompactCodingPlanError::InvalidText {
            field,
            actual_bytes,
            maximum_bytes,
        } => {
            assert_eq!(field, "objective");
            assert_eq!(actual_bytes, MAX_COMPACT_PLAN_OBJECTIVE_BYTES + 1);
            assert_eq!(maximum_bytes, MAX_COMPACT_PLAN_OBJECTIVE_BYTES);
        }
        other => panic!("unexpected compact-plan error: {other}"),
    }
    assert!(detail.contains(&format!(
        "at most {MAX_COMPACT_PLAN_OBJECTIVE_BYTES} UTF-8 bytes"
    )));
}

#[test]
fn implementation_statuses_follow_controller_observed_artifacts_and_mutations() {
    let task = digest("task");
    let initial = facts("r0", &[("src/lib.py", "old")]);
    let mut plan = CompactCodingPlan::new(task);
    plan.set_plan(
        drafts(),
        "implement_core".to_owned(),
        "edit src/lib.py".to_owned(),
        &initial,
    )
    .expect("set plan");

    let view = plan.view(&initial).expect("initial view");
    assert_eq!(view.steps[0].status, CodingStepDisplayStatus::InProgress);
    assert_eq!(view.steps[0].tool_route, vec!["draft.append"]);
    assert_eq!(view.steps[1].status, CodingStepDisplayStatus::Pending);
    assert_eq!(
        view.steps[0].artifact_state,
        CompactPlanArtifactState::Absent
    );
    assert_eq!(
        view.steps[0].verification_status,
        CompactPlanVerificationStatus::NotRun
    );

    plan.record_action(
        "repository_replace src/lib.py",
        "replacement settled",
        CompactPlanActionEffect::Mutation,
    )
    .expect("record mutation");
    let core_written = facts("r1", &[("src/lib.py", "new")]);
    assert_eq!(
        plan.view(&core_written).expect("partial view").steps[0].status,
        CodingStepDisplayStatus::PartiallyImplemented
    );
    plan.update_step(
        "implement_core",
        CompactPlanStepPhase::Implemented,
        None,
        "write tests/test_lib.py",
        None,
        &core_written,
    )
    .expect("advance to tests");
    let view = plan.view(&core_written).expect("implemented core view");
    assert_eq!(
        view.steps[0].status,
        CodingStepDisplayStatus::ImplementedUnverified
    );
    assert_eq!(view.steps[1].status, CodingStepDisplayStatus::InProgress);
    assert_eq!(view.active_step_id.as_deref(), Some("add_tests"));
    plan.record_verification(core_written.workspace_revision, true)
        .expect("record pass against incomplete expected artifacts");
    assert_eq!(
        plan.view(&core_written)
            .expect("incomplete artifact view")
            .steps[0]
            .status,
        CodingStepDisplayStatus::ImplementedUnverified
    );

    plan.record_action(
        "repository_write tests/test_lib.py",
        "file created",
        CompactPlanActionEffect::Mutation,
    )
    .expect("record test mutation");
    let complete = facts(
        "r2",
        &[
            ("src/lib.py", "new"),
            ("src/helper.py", "helper"),
            ("tests/test_lib.py", "tests"),
        ],
    );
    plan.update_step(
        "add_tests",
        CompactPlanStepPhase::Implemented,
        None,
        "run unchanged verifier",
        None,
        &complete,
    )
    .expect("mark tests implemented");
    assert!(
        plan.view(&complete)
            .expect("unverified view")
            .steps
            .iter()
            .all(|step| step.status == CodingStepDisplayStatus::ImplementedUnverified)
    );
}

#[test]
fn new_plans_require_bounded_step_tool_routes() {
    let mut invalid = drafts();
    invalid[0].tool_route.clear();
    let error = CompactCodingPlan::new(digest("task"))
        .set_plan(
            invalid,
            "implement_core".to_owned(),
            "write src/lib.py".to_owned(),
            &facts("r0", &[]),
        )
        .expect_err("new step route must be explicit");
    assert!(matches!(error, CompactCodingPlanError::ToolRouteRequired));
}

#[test]
fn current_verifier_pass_is_invalidated_by_a_workspace_change() {
    let initial = facts("r0", &[("src/lib.py", "old")]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_plan(
        drafts(),
        "implement_core".to_owned(),
        "edit src/lib.py".to_owned(),
        &initial,
    )
    .expect("set plan");
    plan.record_action(
        "repository_replace src/lib.py",
        "replacement settled",
        CompactPlanActionEffect::Mutation,
    )
    .expect("record core mutation");
    let core_written = facts("r1", &[("src/lib.py", "new")]);
    plan.update_step(
        "implement_core",
        CompactPlanStepPhase::Implemented,
        None,
        "write tests/test_lib.py",
        None,
        &core_written,
    )
    .expect("advance to tests");
    plan.record_action(
        "repository_write tests/test_lib.py",
        "file created",
        CompactPlanActionEffect::Mutation,
    )
    .expect("record test mutation");
    let complete = facts(
        "r2",
        &[
            ("src/lib.py", "new"),
            ("src/helper.py", "helper"),
            ("tests/test_lib.py", "tests"),
        ],
    );
    plan.update_step(
        "add_tests",
        CompactPlanStepPhase::Implemented,
        None,
        "run unchanged verifier",
        None,
        &complete,
    )
    .expect("mark tests implemented");

    plan.record_verification(complete.workspace_revision, true)
        .expect("record verifier pass");
    let verified = plan.view(&complete).expect("verified view");
    assert!(
        verified
            .steps
            .iter()
            .all(|step| step.status == CodingStepDisplayStatus::Verified)
    );
    let note = plan
        .handoff_note(&complete)
        .expect("verified note")
        .expect("nonempty plan note");
    assert_eq!(note.next_action, "none");

    let changed = facts(
        "r3",
        &[
            ("src/lib.py", "newer"),
            ("src/helper.py", "helper"),
            ("tests/test_lib.py", "tests"),
        ],
    );
    let stale = plan.view(&changed).expect("stale view");
    assert!(stale.steps.iter().all(|step| {
        step.status == CodingStepDisplayStatus::ImplementedUnverified
            && step.verification_status == CompactPlanVerificationStatus::Stale
    }));
    assert_eq!(
        plan.handoff_note(&changed)
            .expect("stale note")
            .expect("note")
            .next_action,
        "run unchanged verifier"
    );
}

#[test]
fn interrupted_is_an_overlay_and_preserves_the_resume_status_and_next_action() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_plan(
        drafts(),
        "implement_core".to_owned(),
        "inspect the existing module".to_owned(),
        &initial,
    )
    .expect("set plan");
    plan.record_action(
        "repository_read src/lib.py",
        "source inspected",
        CompactPlanActionEffect::Inspection,
    )
    .expect("record read");
    plan.mark_interrupted().expect("mark interrupted");

    let view = plan.view(&initial).expect("interrupted view");
    assert_eq!(view.worker_status, CompactPlanWorkerStatus::Interrupted);
    assert_eq!(view.steps[0].status, CodingStepDisplayStatus::Interrupted);
    assert_eq!(
        view.steps[0].resume_status,
        Some(CodingStepDisplayStatus::InProgress)
    );
    let note = plan.handoff_note(&initial).expect("handoff").expect("note");
    assert_eq!(note.step_id, "implement_core");
    assert_eq!(note.status, CodingStepDisplayStatus::Interrupted);
    assert_eq!(note.last_action, "repository_read src/lib.py");
    assert_eq!(note.result, "interrupted");
    assert_eq!(note.next_action, "inspect the existing module");

    plan.mark_running().expect("resume");
    assert_eq!(
        plan.view(&initial).expect("resumed view").steps[0].status,
        CodingStepDisplayStatus::InProgress
    );
}

#[test]
fn unsupported_status_claims_and_missing_implementation_evidence_are_no_effect() {
    let initial = facts("r0", &[("src/lib.py", "old")]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_plan(
        drafts(),
        "implement_core".to_owned(),
        "edit src/lib.py".to_owned(),
        &initial,
    )
    .expect("set plan");
    let before = plan.clone();
    let error = plan
        .update_step(
            "implement_core",
            CompactPlanStepPhase::Implemented,
            None,
            "write tests/test_lib.py",
            None,
            &initial,
        )
        .expect_err("model intent cannot manufacture implementation");
    assert!(matches!(
        error,
        CompactCodingPlanError::ImplementationEvidenceMissing
    ));
    assert_eq!(plan, before);

    let encoded = serde_json::to_vec(&serde_json::json!({
        "stable_id": "implement_core",
        "requested": "verified"
    }))
    .expect("encode unsupported phase");
    assert!(
        serde_json::from_slice::<CompactPlanStepPhase>(b"\"verified\"").is_err(),
        "verified is deliberately absent from the model-requestable phase enum: {encoded:?}"
    );
}

#[test]
fn blocked_and_rejected_are_explicit_without_erasing_the_plan() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_plan(
        drafts(),
        "implement_core".to_owned(),
        "inspect input contract".to_owned(),
        &initial,
    )
    .expect("set plan");
    plan.update_step(
        "implement_core",
        CompactPlanStepPhase::Blocked,
        None,
        "resolve missing fixture",
        Some("required fixture is absent"),
        &initial,
    )
    .expect("block step");
    let note = plan
        .handoff_note(&initial)
        .expect("blocked note")
        .expect("note");
    assert_eq!(note.status, CodingStepDisplayStatus::Blocked);
    assert_eq!(note.blocker.as_deref(), Some("required fixture is absent"));

    plan.update_step(
        "implement_core",
        CompactPlanStepPhase::Rejected,
        None,
        "implement the tests",
        None,
        &initial,
    )
    .expect("reject blocked step");
    let view = plan.view(&initial).expect("rejected view");
    assert_eq!(view.steps[0].status, CodingStepDisplayStatus::Rejected);
    assert_eq!(view.active_step_id.as_deref(), Some("add_tests"));
}

#[test]
fn invalid_artifact_feedback_names_the_exact_path_and_rule() {
    let mut invalid = drafts();
    invalid[1].expected_artifacts = vec!["lease_ledger/".into()];
    let mut plan = CompactCodingPlan::new(digest("task"));
    let error = plan
        .set_plan(
            invalid,
            "implement_core".into(),
            "write the package".into(),
            &facts("r0", &[]),
        )
        .expect_err("a directory cannot serve as an exact artifact");
    assert!(matches!(
        &error,
        CompactCodingPlanError::InvalidArtifactPath { path, reason }
            if path == "lease_ledger/" && *reason == "a trailing slash names a directory"
    ));
    assert!(error.to_string().contains("lease_ledger/"));
    assert!(error.to_string().contains("trailing slash"));
}

#[test]
fn redundant_update_is_rejected_without_manufacturing_a_revision() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_plan(
        drafts(),
        "implement_core".into(),
        "inspect the existing module".into(),
        &initial,
    )
    .expect("set plan");
    let before = plan.clone();
    let error = plan
        .update_step(
            "implement_core",
            CompactPlanStepPhase::InProgress,
            None,
            "inspect the existing module",
            None,
            &initial,
        )
        .expect_err("identical plan update must not manufacture progress");
    assert!(matches!(
        &error,
        CompactCodingPlanError::RedundantUpdate {
            stable_id,
            next_action,
        } if stable_id == "implement_core" && next_action == "inspect the existing module"
    ));
    assert!(error.to_string().contains("do not call plan.update again"));
    assert!(error.to_string().contains("plan-bound tools"));
    assert_eq!(plan, before);
}

#[test]
fn state_and_model_views_are_integrity_and_size_bounded() {
    let initial = facts("r0", &[]);
    let mut plan = CompactCodingPlan::new(digest("task"));
    plan.set_plan(
        drafts(),
        "implement_core".to_owned(),
        "inspect source and tests".to_owned(),
        &initial,
    )
    .expect("set plan");
    let serialized = plan.to_json().expect("serialize sealed state");
    assert_eq!(
        CompactCodingPlan::from_json(&serialized).expect("restore sealed state"),
        plan
    );
    assert!(
        serde_json::to_vec(&plan.view(&initial).expect("view"))
            .expect("encode view")
            .len()
            <= MAX_COMPACT_PLAN_VIEW_BYTES
    );
    assert!(
        serde_json::to_vec(&plan.handoff_note(&initial).expect("handoff").expect("note"))
            .expect("encode note")
            .len()
            <= MAX_CODING_HANDOFF_NOTE_BYTES
    );

    let mut corrupt = plan.clone();
    corrupt.revision += 1;
    assert!(matches!(
        corrupt.verify_integrity(),
        Err(CompactCodingPlanError::IntegrityMismatch)
    ));
}
