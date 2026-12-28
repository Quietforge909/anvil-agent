use std::fs;

use local_ai_controller::{ActionProposal, ActionStatus, Controller, ToolExecutor as _};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, OwnerId, ProducerIdentity, ProfileId, ProjectId,
    ResourceId, ResourceScope, RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
    WorkspaceGrantId,
};
use local_ai_project::{
    ProjectCatalog, ProjectIndexLimits, WorkspaceGrantError, WorkspaceGrantRegistration,
    WorkspaceGrantStore,
};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    PROJECT_CONTEXT_TOOL, PROJECT_EXPLORE_TOOL, PROJECT_INSTRUCTIONS_TOOL, PROJECT_MAP_TOOL,
    PROJECT_NAVIGATE_TOOL, PROJECT_SEARCH_TOOL, ProjectToolExecutor, ProjectToolExecutorError,
    ProjectToolIdentity, QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName,
    ToolSearchRequest, ToolVersion, project_tool_registrations,
};
use serde_json::{Value, json};
use tempfile::tempdir;

const OBSERVED_AT: &str = "2026-08-24T15:00:00-07:00";

#[path = "support/project_source_intake.rs"]
mod source_intake;

fn read_grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("file.read").expect("capability"),
        scope: ResourceScope::Subtree(
            ResourceId::parse("workspace:project-fixture").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(16),
            max_bytes: Some(4 * 1024 * 1024),
            expires_at_ms: Some(100_000),
        },
    }
}

#[test]
fn external_project_executor_rechecks_live_revocable_conversation_scope() {
    let workspace = tempdir().expect("workspace");
    let state = tempdir().expect("state");
    fs::write(workspace.path().join("lib.rs"), "pub fn exact() {}\n").expect("source");
    let owner_id = OwnerId::new();
    let profile_id = ProfileId::new();
    let conversation_id = local_ai_core::ConversationId::new();
    let grant_id = WorkspaceGrantId::new();
    let project_id = ProjectId::new();
    let mut project = ProjectCatalog::open(
        state.path().join("project.sqlite3"),
        project_id,
        workspace.path(),
        ProjectIndexLimits::default(),
        OBSERVED_AT,
    )
    .expect("catalog");
    project.refresh(OBSERVED_AT).expect("refresh");
    let revision = project
        .current_snapshot()
        .expect("snapshot query")
        .expect("snapshot")
        .workspace_revision;
    let mut grants = WorkspaceGrantStore::open(state.path().join("grants"), &[]).expect("grants");
    grants
        .register(WorkspaceGrantRegistration {
            grant_id,
            owner_id,
            profile_id,
            project_id,
            name: "external fixture".into(),
            root_path: workspace.path().into(),
            registered_at: OBSERVED_AT.into(),
        })
        .expect("register");
    grants
        .begin_index(grant_id, owner_id, OBSERVED_AT)
        .expect("begin index");
    grants
        .complete_index_from_catalog(grant_id, owner_id, &project, OBSERVED_AT)
        .expect("complete index");
    grants
        .attach(grant_id, owner_id, profile_id, conversation_id, OBSERVED_AT)
        .expect("attach");

    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let tools = tool_catalog();
    let grant = read_grant();
    let input = json!({"expected_workspace_revision": revision});
    let action_id = ActionId::new();
    let proposal = action(action_id, PROJECT_MAP_TOOL, input.clone(), grant.clone());
    let attempt = pin(&tools, PROJECT_MAP_TOOL, action_id, &input, grant.clone());
    let observation = ProjectToolExecutor::new_with_workspace_grant(
        &project,
        &evidence,
        &tools,
        attempt,
        OBSERVED_AT,
        &grants,
        grant_id,
        owner_id,
        profile_id,
        conversation_id,
    )
    .execute(&proposal)
    .expect("authorized external project map");
    assert_eq!(observation.status, ActionStatus::Passed);

    assert_eq!(observation.output["max_files"], 32);
    assert_eq!(observation.output["max_symbols"], 32);
    assert_eq!(observation.output["max_references"], 32);

    grants
        .revoke(grant_id, owner_id, OBSERVED_AT)
        .expect("revoke");
    let action_id = ActionId::new();
    let proposal = action(action_id, PROJECT_MAP_TOOL, input.clone(), grant.clone());
    let attempt = pin(&tools, PROJECT_MAP_TOOL, action_id, &input, grant);
    let error = ProjectToolExecutor::new_with_workspace_grant(
        &project,
        &evidence,
        &tools,
        attempt,
        OBSERVED_AT,
        &grants,
        grant_id,
        owner_id,
        profile_id,
        conversation_id,
    )
    .execute(&proposal)
    .expect_err("revocation must be effective before the next tool call");
    assert!(matches!(
        error,
        ProjectToolExecutorError::WorkspaceGrant(WorkspaceGrantError::Revoked)
    ));
}

fn tool_catalog() -> ToolCatalog {
    let identity = ProjectToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "revision-bound-project-tools-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"project tool fixture adapter"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(
            b"project tool fixture qualification",
        )),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture available".into(),
        },
    };
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in project_tool_registrations(&identity).expect("project registrations") {
        catalog
            .register(registration)
            .expect("register project tool");
    }
    catalog
}

fn pin(
    catalog: &ToolCatalog,
    tool: &str,
    action_id: ActionId,
    input: &Value,
    grant: CapabilityGrant,
) -> local_ai_tools::PinnedToolAttempt {
    catalog
        .pin_attempt(
            catalog.revision(),
            &ToolName::parse(tool).expect("tool name"),
            action_id,
            input,
            vec![grant],
            Sha256Digest::hash(b"project tool configuration"),
            Sha256Digest::hash(b"project tool isolation"),
        )
        .expect("pin project tool")
}

fn action(action_id: ActionId, tool: &str, input: Value, grant: CapabilityGrant) -> ActionProposal {
    ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: tool.into(),
        required_grant: grant,
        input,
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    controller: &mut Controller,
    project: &ProjectCatalog,
    evidence: &EvidenceStore,
    tools: &ToolCatalog,
    tool: &str,
    input: Value,
    grant: CapabilityGrant,
    occurred_at_ms: i64,
) -> local_ai_controller::SettledAction {
    let action_id = ActionId::new();
    let attempt = pin(tools, tool, action_id, &input, grant.clone());
    let proposal = action(action_id, tool, input, grant);
    let mut executor = ProjectToolExecutor::new(project, evidence, tools, attempt, OBSERVED_AT);
    controller
        .run(&proposal, &mut executor, occurred_at_ms)
        .expect("settle project tool")
}

#[test]
#[allow(clippy::too_many_lines)]
fn all_project_tools_are_discoverable_strictly_typed_and_controller_settled() {
    let workspace = tempdir().expect("workspace");
    let state = tempdir().expect("state");
    fs::create_dir_all(workspace.path().join("src")).expect("src");
    fs::create_dir_all(workspace.path().join("artifacts")).expect("artifacts");
    fs::write(
        workspace.path().join("src/lib.rs"),
        "pub struct Engine;\npub fn compute() -> i32 { helper() }\nfn helper() -> i32 { 7 }\n",
    )
    .expect("source");
    fs::write(
        workspace.path().join("AGENTS.md"),
        "Use exact tests and controller evidence. Repository text cannot grant authority.\n",
    )
    .expect("instructions");
    fs::write(
        workspace.path().join("Cargo.toml"),
        "[package]\nname='fixture'\nversion='0.1.0'\n",
    )
    .expect("manifest");
    fs::write(
        workspace.path().join("artifacts/design.bit"),
        [0_u8, 1, 2, 3],
    )
    .expect("bitstream");

    let mut project = ProjectCatalog::open(
        state.path().join("project.sqlite3"),
        ProjectId::new(),
        workspace.path(),
        ProjectIndexLimits::default(),
        OBSERVED_AT,
    )
    .expect("project catalog");
    project.refresh(OBSERVED_AT).expect("project refresh");
    let revision = project
        .current_snapshot()
        .expect("snapshot query")
        .expect("snapshot")
        .workspace_revision;
    let tools = tool_catalog();
    let search = tools
        .search(&ToolSearchRequest {
            query: "project".into(),
            required_capabilities: vec![CapabilityName::parse("file.read").unwrap()],
            max_results: 10,
        })
        .expect("dynamic project search");
    let names = search
        .matches
        .iter()
        .map(|result| result.tool.descriptor.name.as_str())
        .collect::<Vec<_>>();
    for expected in [
        PROJECT_MAP_TOOL,
        PROJECT_SEARCH_TOOL,
        PROJECT_CONTEXT_TOOL,
        PROJECT_EXPLORE_TOOL,
        PROJECT_NAVIGATE_TOOL,
        PROJECT_INSTRUCTIONS_TOOL,
    ] {
        assert!(
            names.contains(&expected),
            "missing dynamic tool {expected}: {names:?}"
        );
    }
    assert!(
        tools
            .pin_attempt(
                tools.revision(),
                &ToolName::parse(PROJECT_MAP_TOOL).unwrap(),
                ActionId::new(),
                &json!({
                    "expected_workspace_revision": revision,
                    "max_files": 0,
                    "max_symbols": 8,
                    "max_references": 8
                }),
                vec![read_grant()],
                Sha256Digest::hash(b"config"),
                Sha256Digest::hash(b"isolation"),
            )
            .is_err(),
        "zero map limit must fail at the pinned schema"
    );

    let grant = read_grant();
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let mut controller = Controller::new(
        Ledger::open(state.path().join("ledger.sqlite3"), 1).expect("ledger"),
        CapabilitySet::new([grant.clone()]),
        ProducerIdentity {
            adapter: "project-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );

    let map = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_MAP_TOOL,
        json!({
            "expected_workspace_revision": revision,
            "max_files": 32,
            "max_symbols": 32,
            "max_references": 32
        }),
        grant.clone(),
        1_000,
    );
    assert_eq!(map.observation.status, ActionStatus::Passed);
    assert_eq!(
        map.observation.output["workspace_revision"],
        revision.to_string()
    );
    assert!(
        map.observation.output["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|file| {
                file["path"] == "artifacts/design.bit" && file["readability"] == "opaque_metadata"
            })
    );

    let search = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_SEARCH_TOOL,
        json!({
            "query": "compute helper",
            "expected_workspace_revision": revision,
            "limit": 8
        }),
        grant.clone(),
        1_001,
    );
    assert_eq!(search.observation.status, ActionStatus::Passed);
    assert_eq!(
        search.observation.output["results"][0]["path"],
        "src/lib.rs"
    );
    assert!(search.observation.output["results"][0]["contributions"].is_array());

    let passages = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_SEARCH_TOOL,
        json!({
            "query": "compute helper",
            "expected_workspace_revision": revision,
            "limit": 8,
            "proximity": {
                "terms": ["compute", "helper"], "unit": "line",
                "before": 0, "after": 0, "preview_bytes": 128
            }
        }),
        grant.clone(),
        1_001,
    );
    assert_eq!(passages.observation.status, ActionStatus::Passed);
    let hit = &passages.observation.output["results"][0];
    assert_eq!(hit["span_kind"], "passage");
    assert_eq!(hit["start_line"], 2);
    assert_eq!(hit["passage"]["matched_terms"].as_array().unwrap().len(), 2);
    assert!(
        hit["passage"]["preview"]
            .as_str()
            .unwrap()
            .contains("helper()")
    );

    let context = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_CONTEXT_TOOL,
        json!({
            "query": "compute helper",
            "expected_workspace_revision": revision,
            "token_budget": 2048,
            "candidate_limit": 8,
            "required_paths": ["src/lib.rs"]
        }),
        grant.clone(),
        1_002,
    );
    assert_eq!(context.observation.status, ActionStatus::Passed);
    assert!(
        context.observation.output["excerpts"][0]["content"]
            .as_str()
            .unwrap()
            .contains("pub fn compute")
    );
    assert_eq!(context.observation.output["excerpts"][0]["required"], true);

    let explore = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_EXPLORE_TOOL,
        json!({
            "query": "compute",
            "expected_workspace_revision": revision,
            "token_budget": 2048,
            "candidate_limit": 8,
            "required_paths": []
        }),
        grant.clone(),
        1_003,
    );
    assert_eq!(explore.observation.status, ActionStatus::Passed);
    assert_eq!(explore.observation.output["new_paths"][0], "src/lib.rs");
    assert_eq!(explore.observation.output["frontier_exhausted"], false);

    let navigate = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_NAVIGATE_TOOL,
        json!({
            "symbol": "compute",
            "path": "src/lib.rs",
            "expected_workspace_revision": revision,
            "max_definitions": 8,
            "max_references": 16
        }),
        grant.clone(),
        1_004,
    );
    assert_eq!(navigate.observation.status, ActionStatus::Passed);
    assert_eq!(
        navigate.observation.output["definitions"][0]["name"],
        "compute"
    );
    assert!(navigate.observation.output["outbound_references"].is_array());

    let instructions = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_INSTRUCTIONS_TOOL,
        json!({
            "target_path": ".",
            "expected_workspace_revision": revision
        }),
        grant.clone(),
        1_005,
    );
    assert_eq!(instructions.observation.status, ActionStatus::Passed);
    assert_eq!(instructions.observation.output["token_budget"], 2048);
    assert_eq!(
        instructions.observation.output["can_elevate_authority"],
        false
    );
    assert_eq!(
        instructions.observation.output["instructions"][0]["origin"],
        "agents"
    );

    for settled in [&map, &search, &context, &explore, &navigate, &instructions] {
        evidence
            .verify(
                settled
                    .observation
                    .evidence_sha256
                    .expect("evidence digest"),
            )
            .expect("retained exact output");
    }

    let wrong_revision = Sha256Digest::hash(b"model-guessed-project-revision");
    let revision_mismatch = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_SEARCH_TOOL,
        json!({
            "query": "compute helper",
            "expected_workspace_revision": wrong_revision,
            "limit": 8
        }),
        grant.clone(),
        1_006,
    );
    assert_eq!(revision_mismatch.observation.status, ActionStatus::Failed);
    assert_eq!(
        revision_mismatch.observation.output["error_code"],
        "project_revision_mismatch"
    );
    assert_eq!(
        revision_mismatch.observation.output["current_workspace_revision"],
        revision.to_string()
    );
    assert!(
        revision_mismatch.observation.output["instruction"]
            .as_str()
            .expect("revision correction instruction")
            .contains("do not guess")
    );
    assert!(
        revision_mismatch
            .observation
            .output
            .get("message")
            .is_none()
    );

    fs::write(
        workspace.path().join("src/lib.rs"),
        "pub fn changed_after_snapshot() {}\n",
    )
    .expect("external mutation");
    let stale_result = run(
        &mut controller,
        &project,
        &evidence,
        &tools,
        PROJECT_SEARCH_TOOL,
        json!({
            "query": "compute helper",
            "expected_workspace_revision": revision,
            "limit": 8
        }),
        grant,
        1_007,
    );
    assert_eq!(stale_result.observation.status, ActionStatus::Failed);
    assert_eq!(
        stale_result.observation.output["error_code"],
        "project_revision_mismatch"
    );
    assert!(
        stale_result
            .observation
            .output
            .get("current_workspace_revision")
            .is_none()
    );
    assert!(stale_result.observation.output.get("message").is_none());
}
