//! Audit the complete retained composition, not just the executable catalog.
use local_ai_core::{Sha256Digest, ToolDefinition, ToolSchemaLimits, ToolSchemaValidator};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn record(
    rows: &mut BTreeMap<String, Value>,
    definition: ToolDefinition,
    source: &str,
    state: &str,
) {
    ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
        .unwrap_or_else(|error| panic!("{}: {error}", definition.name));
    let bytes = serde_json::to_vec(&definition).unwrap();
    let name = definition.name.clone();
    assert!(rows.insert(name.clone(), json!({
        "name":name,"source":source,"retained_state":state,
        "contract_sha256":Sha256Digest::hash(&bytes),"definition":definition,
        "evidence_scope":"contract inventory only; not native execution or model qualification"
    })).is_none(), "duplicate contract {name}");
}

#[test]
#[ignore = "Explicit complete-platform contract inventory export; no inference or live state"]
fn export_complete_desktop_migration_inventory() {
    let catalog = crate::runtime_catalog::full_catalog_stress_fixture();
    let mut rows = BTreeMap::new();
    for registration in catalog.catalog().registrations() {
        let name = registration.descriptor.name.clone();
        let definition = catalog
            .catalog()
            .tool_definition(catalog.catalog().revision(), &name)
            .unwrap();
        let state = if name.as_str().starts_with("workspace.candidate.") {
            "controller_owned_hidden"
        } else if name.as_str().starts_with("draft.")
            || matches!(name.as_str(), "file.list" | "file.edit" | "file.replace")
        {
            "retained_backend_replay_alias; fresh model uses file.read/write/patch"
        } else {
            "retained; current availability depends on resources and selected compact surface"
        };
        record(
            &mut rows,
            definition,
            "cumulative_catalog::full_catalog_stress_fixture / production family factories",
            state,
        );
    }
    let core_count = rows.len();
    assert_eq!(core_count, 50);
    for definition in local_ai_tools::catalog_control_definitions(true) {
        record(
            &mut rows,
            definition,
            "local_ai_tools::catalog_control_definitions",
            "retained; permanent mode uses catalog.explore instead",
        );
    }
    for definition in crate::cumulative_goal_control::goal_control_definitions() {
        record(
            &mut rows,
            definition,
            "local_ai_desktop::cumulative_goal_control",
            "instant; lifecycle and explicit owner authorization govern visibility",
        );
    }
    for definition in crate::persistent_memory_tools::declared_definitions() {
        record(
            &mut rows,
            definition,
            "local_ai_desktop::persistent_memory_tools",
            "instant when owner memory root is configured",
        );
    }
    for (definition, source, state) in [
        (
            crate::cumulative_tool_surface::permanent::definition(),
            "cumulative_tool_surface::permanent",
            "permanent common guidance discovery",
        ),
        (
            crate::cumulative_skills::definition(),
            "cumulative_skills",
            "instant; skill operations/bundled tools depend on enabled modes",
        ),
        (
            crate::cumulative_research_notes::definition(),
            "local_ai_desktop::cumulative_research_notes",
            "skill supplies guidance; scoped notebook handler retained",
        ),
        (
            crate::communication::definition(),
            "local_ai_desktop::communication",
            "instant when peer communication is configured",
        ),
        (
            crate::cumulative_checklist::definition(),
            "cumulative_checklist",
            "retained advisory task tracking",
        ),
        (
            crate::cumulative_problems::definition(),
            "cumulative_problems",
            "retained implementation issue tracking",
        ),
        (
            crate::cumulative_tool_surface::work_selection_control_definition("work.select")
                .unwrap(),
            "cumulative_tool_surface",
            "retained historical work-selection control",
        ),
    ] {
        record(&mut rows, definition, source, state);
    }
    for name in ["stage.issue", "stage.issue.update"] {
        record(
            &mut rows,
            crate::cumulative_stage_issue::stage_issue_control_definition(name).unwrap(),
            "cumulative_stage_issue",
            "historical; current interface uses problems",
        );
    }
    for definition in crate::cumulative_tactical_plan::tactical_plan_control_definitions() {
        record(
            &mut rows,
            definition,
            "cumulative_tactical_plan",
            "owner_locked; preserve history/execution implementation, hide fresh discovery",
        );
    }
    assert_eq!(rows.len(), 79);
    assert!(
        !rows.contains_key("catalog.auto_search"),
        "retired CPU helper cannot reenter production inventory"
    );
    let bundled: Value = json!({"name":"desktop.use","disabled":true});
    assert_eq!(bundled["name"], "desktop.use");
    let output = json!({
        "version":1,"source_commit":std::env::var("LOCAL_AI_SOURCE_COMMIT").ok(),
        "registered_core_entries":core_count,"additional_platform_controls":rows.len()-core_count,
        "retained_top_level_names":rows.len(),"tools":rows.into_values().collect::<Vec<_>>(),
        "bundled_tools":[{"contract":bundled,"route":"skill(operation=invoke)",
            "note":"not another always-visible top-level schema; native desktop bridge qualification pending"}],
        "counting":"Includes retained replay aliases and locked/history controls. Excludes the retired CPU helper, skill operations counted as separate tools, and UI services. This is not a completion percentage.",
        "platform_services_not_counted_as_tools":["chat/projects/attachments", "queue/scheduling", "agent/connector setup", "context/compaction/recovery", "permission/cancellation/receipts", "tray/lifecycle", "memory pairing/sync", "model/vector service transport"],
        "qualification":"Declared contract inventory only. All native execution, runtime wiring, real model and complete desktop qualification gates remain separate."
    });
    let path = std::env::var_os("LOCAL_AI_DESKTOP_INVENTORY_EXPORT")
        .expect("explicit inventory export path");
    std::fs::write(path, serde_json::to_vec_pretty(&output).unwrap()).unwrap();
}
