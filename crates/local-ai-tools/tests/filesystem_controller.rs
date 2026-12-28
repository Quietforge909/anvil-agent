use local_ai_controller::{
    ActionObservation, ActionProposal, ActionStatus, Controller, ToolExecutor,
};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
use local_ai_project::{ProjectCatalog, ProjectIndexLimits, ProjectMutationStatus};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    FILE_EDIT_TOOL, FILE_LIST_TOOL, FILE_PATCH_TOOL, FILE_READ_TOOL, FILE_REPLACE_TOOL,
    FileWriteRequest, FilesystemToolExecutor, FilesystemToolIdentity, NativeProjectFilesystem,
    ProjectPath, QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName,
    ToolSearchRequest, ToolVersion, filesystem_tool_registrations,
};
use serde_json::{Value, json};
use std::fs;
use tempfile::tempdir;

fn capability(name: &str) -> CapabilityName {
    CapabilityName::parse(name).expect("capability")
}

fn grant(name: &str, path: &str) -> CapabilityGrant {
    CapabilityGrant {
        name: capability(name),
        scope: ResourceScope::Exact(ResourceId::parse(path).expect("resource")),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(4_096),
            expires_at_ms: Some(10_000),
        },
    }
}

fn catalog() -> ToolCatalog {
    catalog_with_patch_schema(None)
}

fn catalog_with_patch_schema(patch_schema: Option<&Value>) -> ToolCatalog {
    let identity = FilesystemToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "linux-openat2-file-tools-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"fixture adapter"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture available".into(),
        },
    };
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for mut registration in filesystem_tool_registrations(&identity).expect("registrations") {
        if registration.descriptor.name.as_str() == FILE_PATCH_TOOL
            && let Some(schema) = patch_schema
        {
            registration.input_schema = schema.clone();
        }
        catalog.register(registration).expect("register tool");
    }
    catalog
}

#[test]
fn failed_reads_retain_attempted_paths_and_offer_recovery_without_redirecting() {
    let project=tempdir().unwrap();let state=tempdir().unwrap();
    fs::create_dir(project.path().join("src")).unwrap();
    fs::write(project.path().join("src/actual.sv"),"module actual; endmodule\n").unwrap();
    let filesystem=NativeProjectFilesystem::open(project.path(),1024*1024,64).unwrap();
    let evidence=EvidenceStore::open(state.path().join("evidence")).unwrap();let catalog=catalog();
    for (path,expected_error,next_tool,arguments) in [
        ("wrong/actual.sv","not_found","project.search",json!({"query":"actual.sv","limit":16})),
    ] {
        let id=ActionId::new();let required=grant("file.read","workspace:fixture");let input=json!({"path":path});
        let attempt=pin(&catalog,FILE_READ_TOOL,id,&input,required.clone());
        let proposal=action(id,FILE_READ_TOOL,input,required,RetrySafety::Idempotent);
        let mut executor=FilesystemToolExecutor::new(&filesystem,&evidence,&catalog,attempt);
        let result=executor.execute(&proposal).unwrap();
        assert_eq!(result.status,ActionStatus::Failed);assert_eq!(result.output["path"],path);
        assert_eq!(result.output["error_code"],expected_error);assert_eq!(result.output["next_tool"],next_tool);
        assert_eq!(result.output["suggested_arguments"],arguments);assert_eq!(result.output["workspace_mutated"],false);
        assert!(result.output.get("text").is_none());
    }
    assert_eq!(fs::read_to_string(project.path().join("src/actual.sv")).unwrap(),"module actual; endmodule\n");
}

#[test]
fn retained_research_uri_returns_specific_research_read_recovery_without_mutation() {
    let project = tempdir().unwrap();
    let state = tempdir().unwrap();
    let filesystem = NativeProjectFilesystem::open(project.path(), 1024 * 1024, 64).unwrap();
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let catalog = catalog();
    let required = grant("file.read", "workspace:fixture");
    let digest = "906a0b1d86bdf52dc0c0cbafb318e59bf5c98e9b7d21a6bd35671dea7cc73368";
    let input = json!({"path":format!("research://doc:{digest}"),"start_line":1,"end_line":128});
    let id = ActionId::new();
    let attempt = pin(&catalog, FILE_READ_TOOL, id, &input, required.clone());
    let proposal = action(id, FILE_READ_TOOL, input, required, RetrySafety::Idempotent);
    let mut executor = FilesystemToolExecutor::new(&filesystem, &evidence, &catalog, attempt);
    let result = executor.execute(&proposal).unwrap();
    assert_eq!(result.status, ActionStatus::Failed);
    assert_eq!(result.output["error_code"], "research_document_not_project_file");
    assert_eq!(result.output["next_tool"], "research.select");
    assert_eq!(result.output["suggested_arguments"]["document_sha256"], digest);
    assert_eq!(result.output["suggested_arguments"]["operation"], "read_source");
    assert_eq!(result.output["workspace_mutated"], false);
    assert_eq!(fs::read_dir(project.path()).unwrap().count(), 0);
}

#[test]
fn exact_old_new_repair_search_prefers_targeted_edit_over_whole_file_replace() {
    let result = catalog()
        .search(&ToolSearchRequest {
            query: "replace text in an existing file with exact old and new content".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        })
        .expect("search");

    assert_eq!(
        result.matches[0].tool.descriptor.name.as_str(),
        FILE_EDIT_TOOL
    );
    assert!(
        result.matches[0].relevance_score > result.matches[1].relevance_score,
        "targeted edit intent must outrank whole-file replacement"
    );
}

#[test]
fn failed_edit_on_missing_path_searches_for_create_capable_replacement() {
    let result = catalog()
        .search(&ToolSearchRequest {
            query: "file.edit failed because the target file does not exist; create the new complete file"
                .into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        })
        .expect("search");

    assert_eq!(
        result.matches[0].tool.descriptor.name.as_str(),
        FILE_REPLACE_TOOL
    );
    assert!(
        result
            .matches
            .iter()
            .position(|matched| matched.tool.descriptor.name.as_str() == FILE_EDIT_TOOL)
            .is_none_or(|edit| edit > 0),
        "a failed exact edit on a missing path must not reactivate file.edit"
    );
}

#[test]
fn contextual_change_search_prefers_combined_inspect_and_patch() {
    let catalog = catalog();
    let registration = catalog
        .registrations()
        .into_iter()
        .find(|registration| registration.descriptor.name.as_str() == FILE_PATCH_TOOL)
        .expect("file.patch registration");
    assert!(
        registration.input_schema["properties"]
            .get("expected_sha256")
            .is_none(),
        "the model-facing inspect-and-patch schema must not expose the controller digest"
    );
    let result = catalog
        .search(&ToolSearchRequest {
            query: "inspect the latest existing source and atomically patch changed lines using surrounding context without a digest".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        })
        .expect("search");

    assert_eq!(
        result.matches[0].tool.descriptor.name.as_str(),
        FILE_PATCH_TOOL
    );
    assert!(
        result.matches[0].relevance_score > result.matches[1].relevance_score,
        "contextual inspect-and-edit intent must prefer file.patch"
    );
}

#[test]
fn exact_contents_for_later_patching_still_prefers_read_only_file_read() {
    let result = catalog()
        .search(&ToolSearchRequest {
            query: "Read the exact current contents of an existing file at lease_ledger/core.py to get precise lines for patching".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        })
        .expect("search");

    assert_eq!(
        result.matches[0].tool.descriptor.name.as_str(),
        FILE_READ_TOOL,
        "an immediate read-only operation must not be displaced by a later mutation purpose"
    );
    assert!(
        result.matches[0].relevance_score > result.matches[1].relevance_score,
        "file.read must unambiguously outrank file.patch for the retained failing query"
    );
}

fn pin(
    catalog: &ToolCatalog,
    name: &str,
    action_id: ActionId,
    input: &Value,
    grant: CapabilityGrant,
) -> local_ai_tools::PinnedToolAttempt {
    let tool_name = ToolName::parse(name).expect("tool name");
    let search = catalog
        .search(&ToolSearchRequest {
            query: name.into(),
            required_capabilities: vec![grant.name.clone()],
            max_results: 5,
        })
        .expect("search");
    assert!(
        search
            .matches
            .iter()
            .any(|candidate| candidate.tool.descriptor.name == tool_name)
    );
    catalog
        .pin_attempt(
            search.catalog_revision,
            &tool_name,
            action_id,
            input,
            vec![grant],
            Sha256Digest::hash(b"filesystem config"),
            Sha256Digest::hash(b"candidate isolation"),
        )
        .expect("pin")
}

fn action(
    action_id: ActionId,
    kind: &str,
    input: Value,
    required_grant: CapabilityGrant,
    retry_safety: RetrySafety,
) -> ActionProposal {
    ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety,
        action_kind: kind.into(),
        required_grant,
        input,
    }
}

fn controller(state: &std::path::Path, grant: CapabilityGrant) -> Controller {
    Controller::new(
        Ledger::open(state.join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([grant]),
        ProducerIdentity {
            adapter: "filesystem-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    )
}

struct InterruptedFileReplace<'a> {
    filesystem: &'a NativeProjectFilesystem,
    project: &'a mut ProjectCatalog,
    publish: bool,
}

impl ToolExecutor for InterruptedFileReplace<'_> {
    type Error = std::io::Error;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let path = proposal.input["path"]
            .as_str()
            .ok_or_else(|| std::io::Error::other("missing path"))?;
        let ticket = self
            .project
            .prepare_mutation(proposal.action_id, path, "2026-08-24T14:01:00-07:00")
            .map_err(std::io::Error::other)?;
        if self.publish {
            self.filesystem
                .replace_text(&FileWriteRequest {
                    operation_id: proposal.action_id,
                    path: ProjectPath::parse(path).map_err(std::io::Error::other)?,
                    expected_sha256: if proposal.input["overwrite"] == true
                        && proposal.input["expected_sha256"].is_null()
                    {
                        ticket.prior_path_sha256
                    } else {
                        serde_json::from_value(proposal.input["expected_sha256"].clone())
                            .map_err(std::io::Error::other)?
                    },
                    text: proposal.input["text"]
                        .as_str()
                        .ok_or_else(|| std::io::Error::other("missing text"))?
                        .to_owned(),
                })
                .map_err(std::io::Error::other)?;
        }
        Err(std::io::Error::other("injected interruption"))
    }
}

#[test]
fn list_schema_accepts_all_unambiguous_root_representations() {
    let catalog = catalog();
    let required_grant = grant("file.read", "workspace:fixture");
    let name = ToolName::parse(FILE_LIST_TOOL).expect("tool name");
    let revision = catalog.revision();
    assert!(
        catalog
            .pin_attempt(
                revision,
                &name,
                ActionId::new(),
                &json!({"directory": ""}),
                vec![required_grant.clone()],
                Sha256Digest::hash(b"filesystem config"),
                Sha256Digest::hash(b"candidate isolation"),
            )
            .is_ok()
    );
    assert!(
        catalog
            .pin_attempt(
                revision,
                &name,
                ActionId::new(),
                &json!({"directory": null}),
                vec![required_grant],
                Sha256Digest::hash(b"filesystem config"),
                Sha256Digest::hash(b"candidate isolation"),
            )
            .is_ok()
    );
    assert!(
        catalog
            .pin_attempt(
                revision,
                &name,
                ActionId::new(),
                &json!({"directory": "."}),
                vec![grant("file.read", "workspace:fixture")],
                Sha256Digest::hash(b"filesystem config"),
                Sha256Digest::hash(b"candidate isolation"),
            )
            .is_ok()
    );
}

#[test]
fn allowed_file_reads_settle_when_json_output_exceeds_argument_budget() {
    for (name, text) in [
        ("large.rs", "a".repeat(2 * 1024 * 1024)),
        ("escaped.txt", "\u{1}".repeat(200_000)),
    ] {
        let project = tempdir().expect("project");
        let state = tempdir().expect("state");
        fs::write(project.path().join(name), &text).expect("source");
        let filesystem =
            NativeProjectFilesystem::open(project.path(), 8 * 1024 * 1024, 64).expect("filesystem");
        let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
        let catalog = catalog();
        let required_grant = grant("file.read", "workspace:fixture");
        let input = json!({"path":name});
        let action_id = ActionId::new();
        let attempt = pin(
            &catalog,
            FILE_READ_TOOL,
            action_id,
            &input,
            required_grant.clone(),
        );
        let action = action(
            action_id,
            FILE_READ_TOOL,
            input,
            required_grant.clone(),
            RetrySafety::Idempotent,
        );
        let mut executor = FilesystemToolExecutor::new(&filesystem, &evidence, &catalog, attempt);
        let mut settlement_controller = controller(state.path(), required_grant.clone())
            .with_observation_evidence(
                EvidenceStore::open(state.path().join("evidence")).expect("settlement evidence"),
            );
        let settled = settlement_controller
            .run(&action, &mut executor, 200)
            .expect("allowed read must settle");
        assert_eq!(settled.observation.status, ActionStatus::Passed);
        let output = &settled.observation.output;
        assert_eq!(output["text"].as_str(), Some(text.as_str()));
        assert_eq!(
            output["sha256"],
            serde_json::to_value(Sha256Digest::hash(text.as_bytes())).unwrap()
        );
        assert!(
            serde_json::to_vec(output).unwrap().len()
                > ToolSchemaLimits::default().max_argument_bytes
        );
        let event = settlement_controller
            .ledger()
            .settled_action_event(action_id)
            .unwrap()
            .unwrap();
        assert!(serde_json::to_vec(&event.payload).unwrap().len() < 1024);
        let retained_digest =
            serde_json::from_value(event.payload["retained_observation"]["sha256"].clone())
                .unwrap();
        let retained_bytes = event.payload["retained_observation"]["bytes"]
            .as_u64()
            .unwrap();
        assert_eq!(
            retained_digest,
            Sha256Digest::hash(&serde_json::to_vec(&settled.observation).unwrap())
        );
        drop(settlement_controller);
        fs::write(project.path().join(name), "changed after the original read").unwrap();
        let mut reopened = controller(state.path(), required_grant).with_observation_evidence(
            EvidenceStore::open(state.path().join("evidence")).expect("reopened evidence"),
        );
        let replay = reopened
            .run(&action, &mut executor, 201)
            .expect("exact retained replay");
        assert!(!replay.executor_was_called);
        assert_eq!(replay.observation, settled.observation);
        // A same-length corrupt object must fail instead of returning invented
        // content or executing the filesystem read again.
        fs::write(
            evidence.object_path(retained_digest),
            vec![b'!'; usize::try_from(retained_bytes).unwrap()],
        )
        .unwrap();
        assert!(matches!(
            reopened.run(&action, &mut executor, 202),
            Err(local_ai_controller::ControllerError::ObservationEvidence(_))
        ));
        fs::remove_file(evidence.object_path(retained_digest)).unwrap();
        assert!(matches!(
            reopened.run(&action, &mut executor, 203),
            Err(local_ai_controller::ControllerError::ObservationEvidence(_))
        ));
    }
}

#[test]
fn conventional_dot_directory_lists_the_project_root() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("TASK.md"), "build it\n").expect("root file");
    fs::create_dir(project.path().join("fixtures")).expect("root directory");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let required_grant = grant("file.read", "workspace:fixture");
    let input = json!({"directory": "."});
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_LIST_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_LIST_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let mut executor = FilesystemToolExecutor::new(&filesystem, &evidence, &catalog, attempt);
    let mut controller = controller(state.path(), required_grant);
    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled root list");
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(
        settled.observation.output["entries"],
        json!([
            {"path": "TASK.md", "kind": "file"},
            {"path": "fixtures", "kind": "directory"}
        ])
    );
}

#[test]
fn empty_directory_alias_lists_the_project_root() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("TASK.md"), "build it\n").expect("root file");
    fs::create_dir(project.path().join("fixtures")).expect("root directory");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let required_grant = grant("file.read", "workspace:fixture");
    let input = json!({"directory": ""});
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_LIST_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_LIST_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let mut executor = FilesystemToolExecutor::new(&filesystem, &evidence, &catalog, attempt);
    let mut controller = controller(state.path(), required_grant);
    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled root list");
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(
        settled.observation.output["entries"],
        json!([
            {"path": "TASK.md", "kind": "file"},
            {"path": "fixtures", "kind": "directory"}
        ])
    );
}

#[test]
fn pinned_read_runs_through_controller_and_retains_exact_observation() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("value.txt"), "value = 37\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let required_grant = grant("file.read", "workspace:fixture/value.txt");
    let input = json!({"path": "value.txt"});
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_READ_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_READ_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let mut executor = FilesystemToolExecutor::new(&filesystem, &evidence, &catalog, attempt);
    let mut controller = controller(state.path(), required_grant);
    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled read");
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(settled.observation.output["text"], "value = 37\n");
    evidence
        .verify(
            settled
                .observation
                .evidence_sha256
                .expect("observation evidence"),
        )
        .expect("retained output");
}

#[test]
fn stale_replace_is_a_settled_recoverable_observation_not_a_false_success() {
    stale_replace_refuses_write(false);
}

#[test]
fn explicit_read_save_flag_is_optional_typed_and_retained_in_observation() {
    let project=tempdir().unwrap();fs::write(project.path().join("value.txt"),"value = 37\n").unwrap();
    for save in [None,Some(true),Some(false)] {
        let state=tempdir().unwrap();let filesystem=NativeProjectFilesystem::open(project.path(),4096,64).unwrap();
        let evidence=EvidenceStore::open(state.path().join("evidence")).unwrap();let catalog=catalog();
        let required=grant("file.read","workspace:fixture/value.txt");let mut input=json!({"path":"value.txt"});
        if let Some(value)=save {input["save_for_next_turn"]=json!(value)}
        let id=ActionId::new();let attempt=pin(&catalog,FILE_READ_TOOL,id,&input,required.clone());
        let proposal=action(id,FILE_READ_TOOL,input,required.clone(),RetrySafety::Idempotent);
        let mut executor=FilesystemToolExecutor::new(&filesystem,&evidence,&catalog,attempt);let mut control=controller(state.path(),required);
        let settled=control.run(&proposal,&mut executor,200).unwrap();assert_eq!(settled.observation.status,ActionStatus::Passed);
        assert_eq!(settled.observation.output["text"],"value = 37\n");assert_eq!(settled.observation.output.get("save_for_next_turn").and_then(Value::as_bool),save);
    }
}

#[test]
fn explicit_stale_digest_is_not_refreshed_by_complete_overwrite() {
    stale_replace_refuses_write(true);
}

fn stale_replace_refuses_write(overwrite: bool) {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("value.txt"), "current\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let required_grant = grant("file.write", "workspace:fixture/value.txt");
    let input = json!({
        "overwrite":overwrite,
        "path": "value.txt",
        "expected_sha256": Sha256Digest::hash(b"older\n"),
        "text": "replacement\n"
    });
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_REPLACE_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_REPLACE_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let mut executor = FilesystemToolExecutor::new(&filesystem, &evidence, &catalog, attempt);
    let mut controller = controller(state.path(), required_grant);
    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled failure");
    assert_eq!(settled.observation.status, ActionStatus::Failed);
    assert_eq!(settled.observation.output["error_code"], "stale_file");
    assert_eq!(
        fs::read_to_string(project.path().join("value.txt")).expect("unchanged"),
        "current\n"
    );
}

#[test]
fn accepted_nested_replace_creates_parents_and_refreshes_exact_project_context() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("base.rs"), "pub fn base() {}\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let mut project_catalog = ProjectCatalog::open(
        state.path().join("project-context.sqlite3"),
        local_ai_core::ProjectId::new(),
        project.path(),
        ProjectIndexLimits::default(),
        "2026-08-24T14:00:00-07:00",
    )
    .expect("project catalog");
    project_catalog
        .refresh("2026-08-24T14:00:00-07:00")
        .expect("initial project refresh");
    let required_grant = grant("file.write", "workspace:fixture/src/generated/generated.rs");
    let input = json!({
        "path": "src/generated/generated.rs",
        "text": "pub fn generated() {}\n"
    });
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_REPLACE_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_REPLACE_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let mut controller = controller(state.path(), required_grant);
    let settled = {
        let mut executor = FilesystemToolExecutor::new_with_project_catalog(
            &filesystem,
            &evidence,
            &catalog,
            attempt,
            &mut project_catalog,
            "2026-08-24T14:01:00-07:00",
        );
        controller
            .run(&action, &mut executor, 200)
            .expect("settled mutation")
    };
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(
        settled.observation.output["project_refresh"]["project_context_current"],
        true
    );
    assert_eq!(
        settled.observation.output["project_refresh"]["workspace_mutated"],
        true
    );
    assert_eq!(
        settled.observation.output["project_refresh"]["ticket"]["status"],
        "refreshed"
    );
    assert_eq!(
        settled.observation.output["project_refresh"]["created_paths"],
        json!(["src/generated/generated.rs"])
    );
    let ticket = project_catalog
        .load_mutation_ticket(action_id)
        .expect("load ticket")
        .expect("ticket");
    assert_eq!(ticket.status, ProjectMutationStatus::Refreshed);
    let snapshot = project_catalog
        .current_snapshot()
        .expect("current snapshot")
        .expect("snapshot");
    assert!(
        snapshot
            .files
            .iter()
            .any(|file| file.path == "src/generated/generated.rs")
    );
    assert_eq!(
        fs::read_to_string(project.path().join("src/generated/generated.rs"))
            .expect("nested generated file"),
        "pub fn generated() {}\n"
    );
    evidence
        .verify(
            settled
                .observation
                .evidence_sha256
                .expect("observation evidence"),
        )
        .expect("retained mutation output");
}

#[test]
fn credential_like_postimage_settles_and_enters_project_context() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("base.rs"), "pub fn base() {}\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let mut project_catalog = ProjectCatalog::open(
        state.path().join("project-context.sqlite3"),
        local_ai_core::ProjectId::new(),
        project.path(),
        ProjectIndexLimits::default(),
        "2026-08-24T14:00:00-07:00",
    )
    .expect("project catalog");
    project_catalog
        .refresh("2026-08-24T14:00:00-07:00")
        .expect("initial project refresh");
    let prior_revision = project_catalog
        .current_snapshot()
        .expect("current snapshot")
        .expect("snapshot")
        .workspace_revision;
    let required_grant = grant("file.write", "workspace:fixture/generated.py");
    let secret_text = "api_key = 'abcdefghijklmno'\n";
    let input = json!({
        "path": "generated.py",
        "text": secret_text
    });
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_REPLACE_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_REPLACE_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let mut controller = controller(state.path(), required_grant);
    let settled = {
        let mut executor = FilesystemToolExecutor::new_with_project_catalog(
            &filesystem,
            &evidence,
            &catalog,
            attempt,
            &mut project_catalog,
            "2026-08-24T14:01:00-07:00",
        );
        controller
            .run(&action, &mut executor, 200)
            .expect("settle exact indexed postimage")
    };

    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(
        settled.observation.output["sha256"],
        Sha256Digest::hash(secret_text.as_bytes()).to_string()
    );
    assert_eq!(
        settled.observation.output["project_refresh"]["created_paths"],
        json!(["generated.py"])
    );
    assert_eq!(
        settled.observation.output["project_refresh"]["changed_paths"],
        json!([])
    );
    assert_eq!(
        settled.observation.output["project_refresh"]["deleted_paths"],
        json!([])
    );
    assert_eq!(
        fs::read_to_string(project.path().join("generated.py")).expect("exact postimage"),
        secret_text
    );
    let snapshot = project_catalog
        .current_snapshot()
        .expect("current snapshot")
        .expect("snapshot");
    assert_ne!(snapshot.workspace_revision, prior_revision);
    assert!(
        snapshot
            .files
            .iter()
            .any(|file| file.path == "generated.py")
    );
}

#[test]
fn omitted_preimage_digest_cannot_replace_an_existing_file() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("value.txt"), "current\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let required_grant = grant("file.write", "workspace:fixture/value.txt");
    let input = json!({
        "path": "value.txt",
        "text": "replacement\n"
    });
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_REPLACE_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_REPLACE_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let mut executor = FilesystemToolExecutor::new(&filesystem, &evidence, &catalog, attempt);
    let mut controller = controller(state.path(), required_grant);

    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled stale-file refusal");

    assert_eq!(settled.observation.status, ActionStatus::Failed);
    assert_eq!(
        settled.observation.output["error_code"],
        "expected_digest_required"
    );
    assert!(
        settled.observation.output["message"]
            .as_str()
            .is_some_and(|message| message.contains("set overwrite true"))
    );
    assert_eq!(
        fs::read_to_string(project.path().join("value.txt")).expect("unchanged"),
        "current\n"
    );
}

#[test]
fn explicit_complete_overwrite_binds_digest_inside_controller() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("value.txt"), "current\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let mut project_catalog = ProjectCatalog::open(
        state.path().join("project-context.sqlite3"),
        local_ai_core::ProjectId::new(),
        project.path(),
        ProjectIndexLimits::default(),
        "2026-08-24T14:00:00-07:00",
    )
    .expect("project catalog");
    project_catalog
        .refresh("2026-08-24T14:00:00-07:00")
        .expect("initial project refresh");
    let required_grant = grant("file.write", "workspace:fixture/value.txt");
    let input = json!({
        "path": "value.txt",
        "text": "replacement\n", "overwrite": true
    });
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_REPLACE_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_REPLACE_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let mut executor = FilesystemToolExecutor::new_with_project_catalog(
        &filesystem,
        &evidence,
        &catalog,
        attempt,
        &mut project_catalog,
        "2026-08-24T14:01:00-07:00",
    );
    let mut controller = controller(state.path(), required_grant);

    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled complete overwrite");

    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(
        settled.observation.output["previous_sha256"],
        Sha256Digest::hash(b"current\n").to_string()
    );
    assert_eq!(
        fs::read_to_string(project.path().join("value.txt")).expect("replacement"),
        "replacement\n"
    );
    let replay = controller
        .run(&action, &mut executor, 201)
        .expect("replay settled overwrite");
    assert!(!replay.executor_was_called);
    assert_eq!(replay.observation, settled.observation);
    let ticket = project_catalog
        .load_mutation_ticket(action_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        ticket.prior_path_sha256,
        Some(Sha256Digest::hash(b"current\n"))
    );
    assert_eq!(ticket.status, ProjectMutationStatus::Refreshed);
}

#[test]
fn interrupted_replace_reconciles_only_the_exact_postimage_and_replays_without_a_write() {
    interrupted_replace_reconciliation(false);
}

#[test]
fn interrupted_controller_bound_overwrite_reconciles_without_repeating_the_write() {
    interrupted_replace_reconciliation(true);
}

fn interrupted_replace_reconciliation(controller_bound: bool) {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("value.txt"), "before\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let mut project_catalog = ProjectCatalog::open(
        state.path().join("project-context.sqlite3"),
        local_ai_core::ProjectId::new(),
        project.path(),
        ProjectIndexLimits::default(),
        "2026-08-24T14:00:00-07:00",
    )
    .expect("project catalog");
    project_catalog
        .refresh("2026-08-24T14:00:00-07:00")
        .expect("initial project refresh");
    let required_grant = grant("file.write", "workspace:fixture/value.txt");
    let input = if controller_bound {
        json!({"path":"value.txt", "text":"after\n", "overwrite":true})
    } else {
        json!({"path":"value.txt", "expected_sha256":Sha256Digest::hash(b"before\n"), "text":"after\n"})
    };
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_REPLACE_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_REPLACE_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let mut controller = controller(state.path(), required_grant);
    let error = {
        let mut interrupted = InterruptedFileReplace {
            filesystem: &filesystem,
            project: &mut project_catalog,
            publish: true,
        };
        controller
            .run(&action, &mut interrupted, 200)
            .expect_err("injected executor interruption")
    };
    assert!(error.to_string().contains("injected interruption"));
    assert_eq!(
        fs::read_to_string(project.path().join("value.txt")).expect("published file"),
        "after\n"
    );
    assert_eq!(
        project_catalog
            .load_mutation_ticket(action_id)
            .expect("load prepared ticket")
            .expect("prepared ticket")
            .status,
        ProjectMutationStatus::Prepared
    );

    let mut inspector = FilesystemToolExecutor::new_with_project_catalog(
        &filesystem,
        &evidence,
        &catalog,
        attempt,
        &mut project_catalog,
        "2026-08-24T14:02:00-07:00",
    );
    let reconciled = controller
        .reconcile_action(action_id, &mut inspector, 300)
        .expect("reconcile exact postimage");
    assert!(reconciled.reconciler_was_called);
    assert_eq!(reconciled.observation.status, ActionStatus::Passed);
    assert_eq!(
        reconciled.observation.output["sha256"],
        Sha256Digest::hash(b"after\n").to_string()
    );
    let replay = controller
        .reconcile_action(action_id, &mut inspector, 301)
        .expect("replay reconciled mutation");
    assert!(!replay.reconciler_was_called);
    assert_eq!(replay.observation, reconciled.observation);
    assert_eq!(
        fs::read_to_string(project.path().join("value.txt")).expect("unchanged postimage"),
        "after\n"
    );
}

#[test]
fn interrupted_replace_without_publication_settles_failed_and_preserves_the_preimage() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("value.txt"), "before\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let mut project_catalog = ProjectCatalog::open(
        state.path().join("project-context.sqlite3"),
        local_ai_core::ProjectId::new(),
        project.path(),
        ProjectIndexLimits::default(),
        "2026-08-24T14:00:00-07:00",
    )
    .expect("project catalog");
    project_catalog
        .refresh("2026-08-24T14:00:00-07:00")
        .expect("initial project refresh");
    let required_grant = grant("file.write", "workspace:fixture/value.txt");
    let input = json!({
        "path": "value.txt",
        "expected_sha256": Sha256Digest::hash(b"before\n"),
        "text": "after\n"
    });
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_REPLACE_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_REPLACE_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let mut controller = controller(state.path(), required_grant);
    {
        let mut interrupted = InterruptedFileReplace {
            filesystem: &filesystem,
            project: &mut project_catalog,
            publish: false,
        };
        controller
            .run(&action, &mut interrupted, 200)
            .expect_err("injected executor interruption");
    }
    let mut inspector = FilesystemToolExecutor::new_with_project_catalog(
        &filesystem,
        &evidence,
        &catalog,
        attempt,
        &mut project_catalog,
        "2026-08-24T14:02:00-07:00",
    );
    let reconciled = controller
        .reconcile_action(action_id, &mut inspector, 300)
        .expect("reconcile exact preimage");
    assert_eq!(reconciled.observation.status, ActionStatus::Failed);
    assert_eq!(
        reconciled.observation.output["error_code"],
        "interrupted_before_publication"
    );
    assert_eq!(
        fs::read_to_string(project.path().join("value.txt")).expect("preserved preimage"),
        "before\n"
    );
}

#[test]
fn interrupted_replace_rejects_an_unrelated_postimage_without_settling() {
    let project = tempdir().expect("project");
    let state = tempdir().expect("state");
    fs::write(project.path().join("value.txt"), "before\n").expect("file");
    let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).expect("filesystem");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let catalog = catalog();
    let mut project_catalog = ProjectCatalog::open(
        state.path().join("project-context.sqlite3"),
        local_ai_core::ProjectId::new(),
        project.path(),
        ProjectIndexLimits::default(),
        "2026-08-24T14:00:00-07:00",
    )
    .expect("project catalog");
    project_catalog
        .refresh("2026-08-24T14:00:00-07:00")
        .expect("initial project refresh");
    let required_grant = grant("file.write", "workspace:fixture/value.txt");
    let input = json!({
        "path": "value.txt",
        "expected_sha256": Sha256Digest::hash(b"before\n"),
        "text": "after\n"
    });
    let action_id = ActionId::new();
    let attempt = pin(
        &catalog,
        FILE_REPLACE_TOOL,
        action_id,
        &input,
        required_grant.clone(),
    );
    let action = action(
        action_id,
        FILE_REPLACE_TOOL,
        input,
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let mut controller = controller(state.path(), required_grant);
    {
        let mut interrupted = InterruptedFileReplace {
            filesystem: &filesystem,
            project: &mut project_catalog,
            publish: true,
        };
        controller
            .run(&action, &mut interrupted, 200)
            .expect_err("injected executor interruption");
    }
    fs::write(project.path().join("value.txt"), "unrelated\n").expect("unrelated postimage");
    let mut inspector = FilesystemToolExecutor::new_with_project_catalog(
        &filesystem,
        &evidence,
        &catalog,
        attempt,
        &mut project_catalog,
        "2026-08-24T14:02:00-07:00",
    );
    let error = controller
        .reconcile_action(action_id, &mut inspector, 300)
        .expect_err("reject ambiguous postimage");
    assert!(
        error
            .to_string()
            .contains("neither the exact preimage nor postimage")
    );
    assert!(
        controller
            .ledger()
            .settled_action_event(action_id)
            .expect("ledger query")
            .is_none()
    );
}

#[path = "filesystem_controller/exact_edit.rs"]
mod exact_edit;

#[path = "filesystem_controller/contextual_patch.rs"]
mod contextual_patch;

fn run_selected_source(root: &std::path::Path, input: Value) -> ActionObservation {
    run_selected_file_tool(root, FILE_READ_TOOL, input)
}

fn run_selected_file_tool(root: &std::path::Path, name: &str, input: Value) -> ActionObservation {
    let state=tempdir().unwrap();
    let filesystem=NativeProjectFilesystem::open(root,1024*1024,256).unwrap();
    let evidence=EvidenceStore::open(state.path().join("evidence")).unwrap();let catalog=catalog();
    let required=grant("file.read","workspace:fixture");let id=ActionId::new();
    let attempt=pin(&catalog,name,id,&input,required.clone());
    let proposal=action(id,name,input,required.clone(),RetrySafety::Idempotent);
    let mut executor=FilesystemToolExecutor::new(&filesystem,&evidence,&catalog,attempt);let mut control=controller(state.path(),required);
    let result=control.run(&proposal,&mut executor,200).unwrap();
    evidence.verify(result.observation.evidence_sha256.unwrap()).unwrap();result.observation
}

#[test]
fn function_read_preserves_nested_decorated_async_and_complete_long_bodies() {
    let root=tempdir().unwrap();
    let text=format!("@decorator\nasync def login(name):\n    def normalize(value):\n        return value.strip()\n{}    return normalize(name)\n\nOTHER = 7\ndef reset():\n    return OTHER\n", "    # implementation line\n".repeat(150));
    fs::write(root.path().join("auth.py"),&text).unwrap();
    let result=run_selected_source(root.path(),json!({"mode":"function","path":"auth.py","functions":["login","reset"],"save_for_next_turn":true}));
    assert_eq!(result.status,ActionStatus::Passed);let entries=result.output["functions"].as_array().unwrap();assert_eq!(entries.len(),2);
    assert_eq!(entries[0]["start_line"],1);assert!(entries[0]["end_line"].as_u64().unwrap()>128);
    assert!(entries[0]["text"].as_str().unwrap().contains("def normalize"));assert!(entries[0]["text"].as_str().unwrap().ends_with("return normalize(name)\n"));
    assert!(!entries[0]["text"].as_str().unwrap().contains("OTHER = 7"));assert_eq!(entries[1]["text"],"def reset():\n    return OTHER\n");
    assert_eq!(result.output["save_for_next_turn"],true);assert_eq!(result.output["text"],"");
    assert_eq!(entries[0]["sha256"],json!(Sha256Digest::hash(text.as_bytes())));
    let nested=run_selected_source(root.path(),json!({"mode":"function","path":"auth.py","functions":["login::normalize"]}));
    assert_eq!(nested.output["functions"][0]["text"],"    def normalize(value):\n        return value.strip()\n");
}

#[test]
fn function_read_reports_ambiguity_and_folder_locations_without_reading_wrong_body() {
    let root=tempdir().unwrap();fs::create_dir(root.path().join("app")).unwrap();
    fs::write(root.path().join("app/a.py"),"class First:\n    def login(self):\n        return 1\nclass Second:\n    def login(self):\n        return 2\n").unwrap();
    fs::write(root.path().join("app/b.py"),"def reset():\n    return 3\n").unwrap();
    fs::write(root.path().join("app/c.py"),"def reset():\n    return 4\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/passwd",root.path().join("app/out.py")).unwrap();
    let result=run_selected_source(root.path(),json!({"mode":"function","path":"app/a.py","functions":["login","reset","absent"]}));
    assert_eq!(result.status,ActionStatus::Passed);assert_eq!(result.output["functions"],json!([]));
    assert_eq!(result.output["ambiguous_functions"],json!(["login"]));let matches=result.output["matches"].as_array().unwrap();assert_eq!(matches.len(),4);assert!(matches.iter().all(|m|m.get("text").is_none()));
    assert!(matches.iter().any(|m|m["qualified_name"]=="First::login"));assert!(matches.iter().any(|m|m["path"]=="app/b.py"));
    let selected=run_selected_source(root.path(),json!({"mode":"function","path":"app/a.py","functions":["Second.login"]}));assert_eq!(selected.output["functions"][0]["qualified_name"],"Second::login");
    let missing_file=run_selected_source(root.path(),json!({"mode":"function","path":"app/missing.py","functions":["reset"]}));assert_eq!(missing_file.output["matches"].as_array().unwrap().len(),2);
}

#[test]
fn function_read_distinguishes_malformed_source_from_missing_language_support() {
    let root=tempdir().unwrap();
    let broken="def broken():\n    return 'unterminated\n";
    fs::write(root.path().join("bad.py"),broken).unwrap();
    fs::write(root.path().join("notes.md"),"# Notes\n").unwrap();
    for (path,code) in [("bad.py","incomplete_function_source"),("notes.md","function_language_unsupported")] {
        let result=run_selected_source(root.path(),json!({"mode":"function","path":path,"functions":["broken"]}));
        assert_eq!(result.status,ActionStatus::Failed);
        assert_eq!(result.output["error_code"],code);assert_eq!(result.output["path"],path);
        assert_eq!(result.output["sha256"],json!(Sha256Digest::hash(&fs::read(root.path().join(path)).unwrap())));
        assert_eq!(result.output["workspace_mutated"],false);
        assert_eq!(result.output["next_tool"],"file.read");assert_eq!(result.output["mode"],"file");
    }
    assert_eq!(fs::read_to_string(root.path().join("bad.py")).unwrap(),broken);
}

#[test]
fn function_read_uses_language_parsers_and_keeps_document_file_mode() {
    let root=tempdir().unwrap();
    for (path,text,name,inside,outside) in [
        ("module.rs","#[inline]\npub fn login() -> i32 { let _s = \"} fn fake\"; 1 }\nfn reset() {}\n","login","#[inline]","fn reset"),
        ("module.c","int login(void) { /* } fake */ return 1; }\nint reset(void) {return 2;}\n","login","return 1","int reset"),
        ("module.cpp","template<class T> T login(T value) {return value;}\nint reset() {return 2;}\n","login","template<class T>","int reset"),
        ("module.sv","module m;\nfunction automatic int login(input int x);\n  login = x + 1;\nendfunction\ntask reset;\nendtask\nendmodule\n","login","endfunction","task reset"),
        ("module.vhd","package body p is\nfunction login(x: integer) return integer is\nbegin\nreturn x+1;\nend function login;\nend package body;\n","login","end function login", "end package body"),
    ] {
        fs::write(root.path().join(path),text).unwrap();let result=run_selected_source(root.path(),json!({"mode":"function","path":path,"functions":[name]}));assert_eq!(result.status,ActionStatus::Passed,"{path}: {}",result.output);
        let body=result.output["functions"][0]["text"].as_str().unwrap_or_else(||panic!("{path}: {}",result.output));assert!(body.contains(inside),"{path}: {body}");assert!(!body.contains(outside),"{path}: {body}");
    }
    fs::write(root.path().join("notes.md"),"# Goal\nUse login safely.\n").unwrap();
    assert_eq!(run_selected_source(root.path(),json!({"mode":"file","path":"notes.md"})).output["text"],"# Goal\nUse login safely.\n");
    assert_eq!(run_selected_source(root.path(),json!({"mode":"function","path":"notes.md","functions":["login"]})).status,ActionStatus::Failed);
}

#[test]
fn unified_read_lists_directories_and_selects_one_line_or_bounded_pages() {
    let project=tempdir().unwrap(); fs::create_dir(project.path().join("src")).unwrap();
    let text=(1..=200).map(|n|format!("line {n}\n")).collect::<String>();
    fs::write(project.path().join("src/data.txt"),&text).unwrap();
    let listing=run_selected_source(project.path(),json!({"path":"src"}));
    assert_eq!(listing.status,ActionStatus::Passed);
    assert_eq!(listing.output["entries"][0]["path"],"src/data.txt");
    let root=run_selected_source(project.path(),json!({"path":"."}));
    assert_eq!(root.output["entries"][0]["kind"],"directory");
    let line=run_selected_source(project.path(),json!({"path":"src/data.txt","start_line":17}));
    assert_eq!(line.status,ActionStatus::Passed);assert_eq!(line.output["text"],"line 17\n");
    assert_eq!(line.output["start_line"],17);assert_eq!(line.output["end_line"],17);
    let page=run_selected_source(project.path(),json!({"path":"src/data.txt"}));
    assert_eq!(page.output["end_line"],128);assert_eq!(page.output["next_start_line"],129);
    let range=run_selected_source(project.path(),json!({"path":"src/data.txt","start_line":199,"end_line":300}));
    assert_eq!(range.output["text"],"line 199\nline 200\n");
    let invalid=run_selected_source(project.path(),json!({"path":"src","start_line":1}));
    assert_eq!(invalid.status,ActionStatus::Failed);
    assert_eq!(fs::read_to_string(project.path().join("src/data.txt")).unwrap(),text);
}

#[test]
fn read_directory_matches_retained_list_entries_and_isolation() {
    let root=tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::create_dir(root.path().join("empty")).unwrap();
    fs::write(root.path().join("src/main.rs"),"fn main() {}\n").unwrap();
    fs::write(root.path().join("README.md"),"hello\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc",root.path().join("outside")).unwrap();
    for directory in [".","src","empty","outside","../outside","missing"] {
        let read=run_selected_file_tool(root.path(),FILE_READ_TOOL,json!({"path":directory}));
        let list=run_selected_file_tool(root.path(),FILE_LIST_TOOL,json!({"directory":directory}));
        assert_eq!(read.status,list.status,"{directory}");
        if list.status==ActionStatus::Passed {
            assert_eq!(read.output["entries"],list.output["entries"],"{directory}");
        } else { assert_eq!(read.status,ActionStatus::Failed); }
    }
    let file=run_selected_source(root.path(),json!({"path":"README.md"}));
    assert_eq!(file.status,ActionStatus::Passed);
    assert_eq!(file.output["text"],"hello\n");
    assert_eq!(run_selected_source(root.path(),json!({"path":"src","start_line":1})).output["error_code"],"directory_line_bounds");
}

#[test]
fn binary_file_read_returns_bounded_hex_and_recovery_hint() {
    let project = tempdir().unwrap();
    let content = b"\x89PNG\r\n\x1a\n\x00\x80\xff";
    fs::write(project.path().join("fixture.png"), content).unwrap();

    let text = run_selected_source(project.path(), json!({"path":"fixture.png"}));
    assert_eq!(text.status, ActionStatus::Failed);
    assert_eq!(text.output["error_code"], "non_utf8_file");
    assert_eq!(text.output["suggested_arguments"], json!({"path":"fixture.png","mode":"binary"}));

    let preview = run_selected_source(
        project.path(),
        json!({"path":"fixture.png","mode":"binary","offset_bytes":8,"max_bytes":2}),
    );
    assert_eq!(preview.status, ActionStatus::Passed);
    assert_eq!(preview.output["format"], "png");
    assert_eq!(preview.output["sha256"], Sha256Digest::hash(content).to_string());
    assert_eq!(preview.output["bytes"], 11);
    assert_eq!(preview.output["preview_bytes"], 2);
    assert_eq!(preview.output["hex"], "0080");
    assert_eq!(preview.output["next_offset_bytes"], 10);
    let model_view = local_ai_tools::outcome::model_observation("file.read", &preview);
    assert_eq!(model_view["output"], preview.output);

    let eof = run_selected_source(
        project.path(), json!({"path":"fixture.png","mode":"binary","offset_bytes":99}),
    );
    assert_eq!(eof.status, ActionStatus::Passed);
    assert_eq!(eof.output["hex"], "");
    assert_eq!(eof.output["truncated"], false);
    assert!(eof.output.get("next_offset_bytes").is_none());

    #[cfg(unix)]
    std::os::unix::fs::symlink("fixture.png", project.path().join("alias.png")).unwrap();
    let linked = run_selected_source(project.path(), json!({"path":"alias.png","mode":"binary"}));
    assert_eq!(linked.status, ActionStatus::Failed);
    assert_eq!(fs::read(project.path().join("fixture.png")).unwrap(), content);
}

#[test]
fn file_read_detects_utf16_without_mutating_source_or_provenance() {
    let project=tempdir().unwrap();
    for le in [true,false] {
        let mut raw=if le{vec![255,254]}else{vec![254,255]};
        for u in "first Ω\r\nsecond 🌟\r\n".encode_utf16(){raw.extend(if le{u.to_le_bytes()}else{u.to_be_bytes()});}
        fs::write(project.path().join("encoded.txt"),&raw).unwrap();
        let result=run_selected_source(project.path(),json!({"path":"encoded.txt","start_line":2}));
        assert_eq!(result.status,ActionStatus::Passed);
        assert_eq!(result.output["text"],"second 🌟\r\n");
        assert_eq!(result.output["encoding"],if le{"utf-16le"}else{"utf-16be"});
        assert_eq!(result.output["sha256"],json!(Sha256Digest::hash(&raw)));
        assert_eq!(result.output["bytes"],raw.len());
        assert_eq!(fs::read(project.path().join("encoded.txt")).unwrap(),raw);
    }
}

#[test]
fn binary_file_read_compacts_long_byte_runs_in_model_view() {
    let project = tempdir().unwrap();
    let mut content = vec![0x4d, 0x5a, 0x80, 0x01];
    content.extend([0; 64]);
    content.extend([0xff; 16]);
    content.extend([0x50, 0x45, 0x00, 0x00, 0x64, 0x86]);
    fs::write(project.path().join("fixture.bin"), &content).unwrap();

    let observation = run_selected_source(
        project.path(),
        json!({"path":"fixture.bin","mode":"binary","offset_bytes":2,"max_bytes":86}),
    );
    assert_eq!(observation.status, ActionStatus::Passed);
    let view = local_ai_tools::outcome::model_observation("file.read", &observation);
    assert_eq!(view["status"], "partial_read");
    assert_eq!(view["output"]["hex_preview"], "0x0002  80 01\n0x0004  00 x 64\n0x0044  ff x 16\n0x0054  50 45 00 00");
    assert!(view["output"].get("hex").is_none());
    assert_eq!(view["output"]["preview_bytes"], 86);
    assert_eq!(view["output"]["next_offset_bytes"], 88);
    assert_eq!(view["output"]["sha256"], Sha256Digest::hash(&content).to_string());

    let retained = content[2..88].iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    assert_eq!(observation.output["hex"], retained);
    assert_eq!(fs::read(project.path().join("fixture.bin")).unwrap(), content);
}

#[test]
fn patch_refreshes_peer_changes_or_missing_snapshot_without_losing_target_checks() {
    for initial_snapshot in [false, true] {
        let project = tempdir().unwrap();
        let state = tempdir().unwrap();
        fs::write(project.path().join("target.txt"), "before\n").unwrap();
        let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).unwrap();
        let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
        let catalog = catalog();
        let mut project_catalog = ProjectCatalog::open(
            state.path().join("project-context.sqlite3"), local_ai_core::ProjectId::new(),
            project.path(), ProjectIndexLimits::default(), "2026-12-04T14:00:00-07:00",
        ).unwrap();
        if initial_snapshot { project_catalog.refresh("2026-12-04T14:00:00-07:00").unwrap(); }
        fs::write(project.path().join("peer.txt"), "peer work\n").unwrap();
        let required_grant = grant("file.write", "workspace:fixture/target.txt");
        let input = json!({"path":"target.txt", "old_text":"before", "new_text":"after"});
        let action_id = ActionId::new();
        let attempt = pin(&catalog, FILE_PATCH_TOOL, action_id, &input, required_grant.clone());
        let action = action(action_id, FILE_PATCH_TOOL, input, required_grant.clone(), RetrySafety::RequiresReconciliation);
        let mut controller = controller(state.path(), required_grant);
        let settled = {
            let mut executor = FilesystemToolExecutor::new_with_project_catalog(
                &filesystem, &evidence, &catalog, attempt, &mut project_catalog, "2026-12-04T14:01:00-07:00");
            controller.run(&action, &mut executor, 200).unwrap()
        };
        assert_eq!(settled.observation.status, ActionStatus::Passed, "{:?}", settled.observation.output);
        assert_eq!(settled.observation.output["project_refresh"]["project_context_current"], true);
        assert_eq!(fs::read_to_string(project.path().join("target.txt")).unwrap(), "after\n");
        assert_eq!(fs::read_to_string(project.path().join("peer.txt")).unwrap(), "peer work\n");
    }
}
