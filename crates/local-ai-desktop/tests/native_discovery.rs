//! Production-library control metadata and retained history component checks.
//! Synthetic history is never evidence of model execution or UI qualification.
use local_ai_controller::{
    CompactCodingPlan, CompactCodingPlanFacts, CompactCodingPlanStepDraft, CompactPlanActionEffect,
};
use local_ai_core::{EventId, PlanId, PlanNodeId, Sha256Digest, TaskId, WorkbenchId};
use local_ai_desktop::{
    cumulative_tactical_plan::{CumulativeTacticalPlanScope, CumulativeTacticalPlanStore},
    model_tool_definitions,
};
use local_ai_store::EvidenceStore;
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};

fn write(path: &Path, bytes: &[u8]) {
    let mut file = local_ai_host::private_fs::create_file(path, false).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn shipped_control_factory_cannot_expose_the_retired_test_helper() {
    // Integration tests link the production library: cfg(test) is false there.
    // The qualification command deliberately supplies the old helper setting.
    assert_eq!(
        local_ai_desktop::cumulative_tool_surface::fixed_helper_recommendations(),
        None
    );
    assert!(model_tool_definitions::catalog_control_definition("catalog.auto_search").is_none());
    assert!(model_tool_definitions::catalog_control_definition("not.a.real.tool").is_none());
    let mut definitions = Vec::new();
    for name in [
        "catalog.search",
        "catalog.load",
        "catalog.request",
        "goal.create",
        "goal.status",
        "goal.update",
        "goal.pause",
        "goal.resume",
        "goal.resume_after",
        "goal.finish",
        "goal.cancel",
        "checklist",
        "problems",
        "project.instruction",
        "memory.personal",
        "memory.knowledge",
    ] {
        let observed = model_tool_definitions::catalog_control_definition(name);
        if ["project.instruction", "memory.personal", "memory.knowledge"].contains(&name)
            && !local_ai_desktop::persistent_memory_tools::enabled()
        {
            assert!(
                observed.is_none(),
                "Disabled memory must not advertise callable controls"
            );
            continue;
        }
        let definition = observed.unwrap();
        assert_eq!(definition.name, name);
        definitions.push(definition);
    }
    let bytes = serde_json::to_vec_pretty(&definitions).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("CPU helper"));
    if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_DISCOVERY_EVIDENCE_ROOT") {
        let root = PathBuf::from(parent).join(format!(
            "native-control-definitions-{}",
            uuid::Uuid::now_v7()
        ));
        local_ai_host::private_fs::create_directory(&root).unwrap();
        write(&root.join("definitions.json"), &bytes);
        write(&root.join("readback.json"),&serde_json::to_vec_pretty(&json!({
            "scope":"production library schema factory only; not live availability, effects or UI qualification",
            "execution_os":std::env::consts::OS,"definition_count":definitions.len(),
            "definitions_sha256":Sha256Digest::hash(&bytes),"retired_helper_absent":true,
            "legacy_helper_setting":std::env::var("LOCAL_AI_FIXED_HELPER_RECOMMENDATIONS").ok(),
            "inference_dispatched":false,"installed_state_changed":false
        })).unwrap());
        println!("Native control evidence: {}", root.display());
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn retained_plan_history_reopens_without_reenabling_model_planning() {
    let temporary = tempfile::tempdir().unwrap();
    let parent = std::env::var_os("LOCAL_AI_NATIVE_DISCOVERY_EVIDENCE_ROOT")
        .map_or_else(|| temporary.path().to_path_buf(), PathBuf::from);
    let root = parent.join(format!("native-retained-plan-{}", uuid::Uuid::now_v7()));
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
    let scope = CumulativeTacticalPlanScope {
        workbench_id: WorkbenchId::new(),
        task_id: TaskId::new(),
        plan_id: PlanId::new(),
        plan_revision: 1,
        plan_integrity_sha256: Sha256Digest::hash(b"synthetic retained plan"),
        node_id: PlanNodeId::new(),
        task_sha256: Sha256Digest::hash(b"synthetic owner work"),
    };
    let facts = CompactCodingPlanFacts {
        workspace_revision: Sha256Digest::hash(b"synthetic workspace"),
        artifacts: BTreeMap::new(),
    };
    let mut plan = CompactCodingPlan::new(scope.task_sha256);
    plan.set_plan(
        vec![
            CompactCodingPlanStepDraft {
                stable_id: "inspect".into(),
                objective: "Inspect retained state".into(),
                expected_artifacts: vec![],
                tool_route: vec!["file.read".into()],
            },
            CompactCodingPlanStepDraft {
                stable_id: "verify".into(),
                objective: "Verify retained state".into(),
                expected_artifacts: vec![],
                tool_route: vec!["process.run".into()],
            },
        ],
        "inspect".into(),
        "Read retained evidence".into(),
        &facts,
    )
    .unwrap();
    let plans = root.join("plans");
    let store = CumulativeTacticalPlanStore::open(&plans).unwrap();
    let event = EventId::new();
    let first = store
        .commit(&evidence, &scope, event, None, plan.clone(), None, 10)
        .unwrap();
    assert_eq!(
        store
            .commit(&evidence, &scope, event, None, plan.clone(), None, 10)
            .unwrap(),
        first
    );
    plan.record_action("file.replace", "passed", CompactPlanActionEffect::Mutation)
        .unwrap();
    let second = store
        .commit(
            &evidence,
            &scope,
            EventId::new(),
            Some(first.evidence_sha256),
            plan,
            None,
            20,
        )
        .unwrap();
    drop(store);
    let store = CumulativeTacticalPlanStore::open(&plans).unwrap();
    assert_eq!(store.load(&evidence, &scope).unwrap().unwrap(), second);
    assert_eq!(store.integrity_check(&evidence).unwrap(), 1);
    let pointer = plans.join(format!("workbench-{}.json", scope.workbench_id));
    assert!(local_ai_host::private_fs::is_owner_private(&pointer).unwrap());
    let bytes = std::fs::read(&pointer).unwrap();
    let alias = root.join("pointer-alias.json");
    std::fs::hard_link(&pointer, &alias).unwrap();
    assert!(store.load(&evidence, &scope).is_err());
    std::fs::remove_file(alias).unwrap();
    std::fs::write(&pointer, b"{broken").unwrap();
    assert!(store.load(&evidence, &scope).is_err());
    std::fs::write(&pointer, &bytes).unwrap();
    assert_eq!(store.load(&evidence, &scope).unwrap().unwrap(), second);
    for (name, record) in [("first", &first), ("second", &second)] {
        let bytes = evidence
            .read_verified(record.evidence_sha256, record.evidence_bytes, 128 * 1024)
            .unwrap();
        write(&root.join(format!("{name}.json")), &bytes);
    }
    write(&root.join("readback.json"),&serde_json::to_vec_pretty(&json!({
        "scope":"synthetic retained history component; no new model plan or tool effects",
        "execution_os":std::env::consts::OS,"scope_binding":scope,
        "first_sha256":first.evidence_sha256,"second_sha256":second.evidence_sha256,
        "exact_replay":true,"reopened":true,"history_verified":true,"linked_pointer_rejected":true,
        "corruption_rejected_without_reset":true,"inference_dispatched":false,"installed_state_changed":false
    })).unwrap());
    if std::env::var_os("LOCAL_AI_NATIVE_DISCOVERY_EVIDENCE_ROOT").is_some() {
        println!("Native retained history: {}", root.display());
    }
}
