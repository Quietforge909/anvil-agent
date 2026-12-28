use super::*;
use local_ai_controller::CompactCodingPlanFacts;

#[test]
#[ignore = "requires an audited retained completion plan and private evidence snapshot"]
fn retained_completion_repair_reopen_commits_and_replays() {
    let config_path = std::env::var_os("LOCAL_AI_COMPLETION_PLAN_REOPEN_CONFIG")
        .expect("retained completion-plan fixture config");
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(config_path).unwrap()).unwrap();
    let scope: CumulativeTacticalPlanScope =
        serde_json::from_value(config["scope"].clone()).unwrap();
    let facts: CompactCodingPlanFacts = serde_json::from_value(config["facts"].clone()).unwrap();
    let occurred_at_ms = config["occurred_at_ms"].as_i64().unwrap();
    let root = tempfile::tempdir().unwrap();
    let plans_root = root.path().join("plans");
    let store = CumulativeTacticalPlanStore::open(&plans_root).unwrap();
    let pointer = store.head_path(scope.workbench_id);
    fs::copy(config["head_pointer"].as_str().unwrap(), &pointer).unwrap();
    local_ai_host::private_fs::restrict(&pointer).unwrap();
    let evidence = EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
    let current = store.load(&evidence, &scope).unwrap().unwrap();
    assert_eq!(current.record.plan.revision, 53);
    assert!(current.record.plan.final_stage_ready_for_review(&facts));
    let mut reopened = current.record.plan.clone();
    assert!(reopened.reopen_final_review_step(&facts).unwrap());
    let event_id = EventId::new();
    let first = store
        .commit(
            &evidence,
            &scope,
            event_id,
            Some(current.evidence_sha256),
            reopened.clone(),
            None,
            occurred_at_ms,
        )
        .expect("reopened completion repair must append a durable plan revision");
    assert_eq!(first.record.plan.revision, 54);
    let step = first.record.plan.steps.last().unwrap();
    assert_eq!(step.phase, CompactPlanStepPhase::InProgress);
    assert!(!step.action_observed && !step.mutation_observed);
    assert!(step.passed_checks.is_empty());
    assert!(!first.record.plan.final_stage_ready_for_review(&facts));
    drop(store);
    drop(evidence);
    let store = CumulativeTacticalPlanStore::open(&plans_root).unwrap();
    let evidence = EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
    let restored = store.load(&evidence, &scope).unwrap().unwrap();
    assert_eq!(restored, first);
    assert_eq!(
        store
            .commit(
                &evidence,
                &scope,
                event_id,
                Some(current.evidence_sha256),
                reopened.clone(),
                None,
                occurred_at_ms,
            )
            .unwrap(),
        first
    );
    assert!(!reopened.reopen_final_review_step(&facts).unwrap());
    assert_eq!(reopened, restored.record.plan);
    assert!(matches!(
        store.commit(
            &evidence,
            &scope,
            EventId::new(),
            Some(current.evidence_sha256),
            reopened,
            None,
            occurred_at_ms,
        ),
        Err(CumulativeTacticalPlanError::StaleRevision)
    ));
}
