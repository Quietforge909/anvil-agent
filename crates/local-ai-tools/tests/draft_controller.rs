
use local_ai_controller::{ActionProposal, ActionStatus, Controller, SettledAction};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, DraftId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, TaskId, ToolSchemaLimits,
};
use local_ai_project::{ProjectCatalog, ProjectIndexLimits};
use local_ai_research::ResearchArtifactGroundingSource;
use local_ai_store::{ActionPreparation, DraftStore, EvidenceStore, Ledger};
use local_ai_tools::{
    DRAFT_APPEND_TOOL, DRAFT_BEGIN_TOOL, DRAFT_COMMIT_TOOL, DRAFT_REBASE_TOOL, DraftLimits,
    DraftManager, DraftManagerError, DraftMutationReceipt, DraftToolExecutor, DraftToolIdentity,
    NativeProjectFilesystem, QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName,
    ToolSearchRequest, ToolVersion, WorkspaceRevisionProvider, draft_tool_registrations,
};
use serde_json::{Value, json};
use std::cell::Cell;
use std::fs;
use tempfile::tempdir;

struct FixtureRevision(Cell<Sha256Digest>);

impl WorkspaceRevisionProvider for FixtureRevision {
    fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError> {
        Ok(self.0.get())
    }
}

struct ProjectRevision<'a>(&'a ProjectCatalog);

impl WorkspaceRevisionProvider for ProjectRevision<'_> {
    fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError> {
        self.0
            .current_snapshot()
            .map_err(|error| DraftManagerError::WorkspaceRevisionUnavailable(error.to_string()))?
            .map(|snapshot| snapshot.workspace_revision)
            .ok_or_else(|| {
                DraftManagerError::WorkspaceRevisionUnavailable(
                    "test project catalog has no current snapshot".into(),
                )
            })
    }
}

fn capability(name: &str) -> CapabilityName {
    CapabilityName::parse(name).expect("capability")
}

fn grant(name: &str) -> CapabilityGrant {
    CapabilityGrant {
        name: capability(name),
        scope: ResourceScope::Exact(
            ResourceId::parse("workspace:fixture").expect("workspace resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(32),
            max_bytes: Some(8 * 1024 * 1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn catalog() -> ToolCatalog {
    let identity = DraftToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "sqlite-cas-transactional-drafts-v2".to_owned(),
        adapter_sha256: Sha256Digest::hash(b"fixture draft adapter"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture available".to_owned(),
        },
    };
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in draft_tool_registrations(&identity).expect("draft registrations") {
        catalog.register(registration).expect("register draft tool");
    }
    catalog
}

#[test]
fn scaffold_language_routes_to_durable_draft_start() {
    let catalog = catalog();
    let result = catalog
        .search(&ToolSearchRequest {
            query: "Scaffold a package with module entry points and command line parsing".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        })
        .expect("search real draft descriptors");
    assert!(
        result
            .matches
            .iter()
            .any(|matched| matched.tool.descriptor.name.as_str() == DRAFT_BEGIN_TOOL),
        "ordinary scaffold language did not resolve draft.begin: {:?}",
        result
            .matches
            .iter()
            .map(|matched| matched.tool.descriptor.name.as_str())
            .collect::<Vec<_>>()
    );
}

#[test]
fn append_schema_serializes_compare_and_swap_identity_before_bulk_text() {
    let catalog = catalog();
    let definition = catalog
        .tool_definition(
            catalog.revision(),
            &ToolName::parse(DRAFT_APPEND_TOOL).expect("append tool name"),
        )
        .expect("append definition");
    let encoded = serde_json::to_string(&definition.input_schema).expect("serialize schema");
    let draft_id = encoded.find("\"draft_id\"").expect("draft ID property");
    let offset = encoded
        .find("\"expected_offset\"")
        .expect("offset property");
    let version = encoded
        .find("\"expected_version\"")
        .expect("version property");
    let revision = encoded
        .find("\"expected_workspace_revision\"")
        .expect("revision property");
    let text = encoded.find("\"text\"").expect("bulk text property");
    assert!(draft_id < offset);
    assert!(offset < version);
    assert!(version < revision);
    assert!(revision < text);
    assert!(!encoded.contains("\"content\":{"));
    assert_eq!(
        definition.input_schema["properties"]["expected_offset"]["description"],
        "Exact accepted_bytes from the current open draft record; never use a draft.inspect read offset or tail-read offset."
    );
    assert_eq!(
        definition.input_schema["properties"]["text"]["description"],
        "UTF-8 continuation beginning exactly at expected_offset."
    );
}

fn pin(
    catalog: &ToolCatalog,
    name: &str,
    action_id: ActionId,
    input: &Value,
    required_grant: CapabilityGrant,
) -> local_ai_tools::PinnedToolAttempt {
    let tool_name = ToolName::parse(name).expect("tool name");
    catalog
        .pin_attempt(
            catalog.revision(),
            &tool_name,
            action_id,
            input,
            vec![required_grant],
            Sha256Digest::hash(b"draft configuration"),
            Sha256Digest::hash(b"candidate isolation"),
        )
        .expect("pin exact draft attempt")
}

fn proposal(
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
        action_kind: kind.to_owned(),
        required_grant,
        input,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute<'resources>(
    controller: &mut Controller,
    manager: &mut DraftManager<'resources>,
    evidence: &'resources EvidenceStore,
    catalog: &'resources ToolCatalog,
    action: &ActionProposal,
    occurred_at_ms: i64,
) -> SettledAction {
    let attempt = pin(
        catalog,
        &action.action_kind,
        action.action_id,
        &action.input,
        action.required_grant.clone(),
    );
    let mut executor = DraftToolExecutor::new(manager, evidence, catalog, attempt, occurred_at_ms);
    controller
        .run(action, &mut executor, occurred_at_ms)
        .expect("settled draft action")
}

#[allow(clippy::too_many_arguments)]
fn execute_with_grounding<'resources>(
    controller: &mut Controller,
    manager: &mut DraftManager<'resources>,
    evidence: &'resources EvidenceStore,
    catalog: &'resources ToolCatalog,
    action: &ActionProposal,
    occurred_at_ms: i64,
    grounding: &'resources [ResearchArtifactGroundingSource],
) -> SettledAction {
    let attempt = pin(
        catalog,
        &action.action_kind,
        action.action_id,
        &action.input,
        action.required_grant.clone(),
    );
    let mut executor = DraftToolExecutor::new(manager, evidence, catalog, attempt, occurred_at_ms)
        .with_research_grounding_sources(grounding);
    controller
        .run(action, &mut executor, occurred_at_ms)
        .expect("settled grounded draft action")
}

#[test]
#[allow(clippy::too_many_lines)] // One scenario proves rejection, retained correction state, and accepted publication.
fn research_grounding_blocks_false_version_before_mutation_and_receipts_supported_content() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision(Cell::new(Sha256Digest::hash(b"grounded revision")));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("draft manager");
    let grounding = vec![ResearchArtifactGroundingSource {
        report_evidence_sha256: Sha256Digest::hash(b"accepted research report"),
        source_id: "source:cpython".into(),
        urls: vec!["https://docs.python.org/3/library/tarfile.html".into()],
        accepted_claims: vec![
            "Filtering support was added in Python 3.12.".into(),
            "Python 3.14 makes data the default extraction filter.".into(),
        ],
    }];
    let catalog = catalog();
    let required_grant = grant("file.write");
    let mut controller = Controller::new(
        Ledger::open(control.join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([required_grant.clone()]),
        ProducerIdentity {
            adapter: "grounded-draft-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );

    let bad = manager
        .begin(
            ActionId::new(),
            Sha256Digest::hash(b"bad begin"),
            &local_ai_tools::ProjectPath::parse("research.json").expect("path"),
            100,
        )
        .expect("begin bad draft")
        .draft;
    let bad = manager
        .append(
            ActionId::new(),
            Sha256Digest::hash(b"bad append"),
            bad.draft_id,
            bad.version,
            bad.accepted_bytes,
            bad.base_workspace_revision,
            r#"{"sources":[{"url":"https://docs.python.org/3/library/tarfile.html","finding":"From Python 3.12 the data filter is default."}]}"#,
            110,
        )
        .expect("append bad draft")
        .draft;
    let bad_commit = proposal(
        ActionId::new(),
        DRAFT_COMMIT_TOOL,
        json!({
            "draft_id": bad.draft_id,
            "expected_version": bad.version,
            "expected_workspace_revision": bad.base_workspace_revision
        }),
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let rejected = execute_with_grounding(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &bad_commit,
        120,
        &grounding,
    );
    assert_eq!(rejected.observation.status, ActionStatus::Failed);
    assert_eq!(
        rejected.observation.output["error_code"],
        "research_artifact_grounding_rejected"
    );
    assert_eq!(rejected.observation.output["workspace_mutated"], false);
    assert_eq!(rejected.observation.output["unsupported_literal"], "3.12");
    assert!(!project.join("research.json").exists());
    assert!(
        manager
            .read_open_draft_text(bad.draft_id)
            .expect("rejected draft remains available for correction")
            .contains("From Python 3.12")
    );

    let good = manager
        .begin(
            ActionId::new(),
            Sha256Digest::hash(b"good begin"),
            &local_ai_tools::ProjectPath::parse("supported.json").expect("path"),
            130,
        )
        .expect("begin good draft")
        .draft;
    let supported = r#"{"sources":[{"url":"https://docs.python.org/3/library/tarfile.html","finding":"Python 3.14 makes data the default extraction filter."}]}"#;
    let good = manager
        .append(
            ActionId::new(),
            Sha256Digest::hash(b"good append"),
            good.draft_id,
            good.version,
            good.accepted_bytes,
            good.base_workspace_revision,
            supported,
            140,
        )
        .expect("append good draft")
        .draft;
    let good_commit = proposal(
        ActionId::new(),
        DRAFT_COMMIT_TOOL,
        json!({
            "draft_id": good.draft_id,
            "expected_version": good.version,
            "expected_workspace_revision": good.base_workspace_revision
        }),
        required_grant,
        RetrySafety::RequiresReconciliation,
    );
    let committed = execute_with_grounding(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &good_commit,
        150,
        &grounding,
    );
    assert_eq!(committed.observation.status, ActionStatus::Passed);
    assert_eq!(
        committed.observation.output["research_grounding"]["artifact_sha256"],
        json!(Sha256Digest::hash(supported.as_bytes()))
    );
    assert_eq!(
        fs::read_to_string(project.join("supported.json")).expect("grounded source"),
        supported
    );

    // The current owner policy keeps the same evidence as a diagnostic. It
    // does not turn a literal matcher into a veto over the model's document.
    let original = manager.read_open_draft_text(bad.draft_id).unwrap();
    let owner_commit = proposal(
        ActionId::new(),
        DRAFT_COMMIT_TOOL,
        json!({"draft_id":bad.draft_id,"expected_version":bad.version,
            "expected_workspace_revision":bad.base_workspace_revision}),
        bad_commit.required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let attempt = pin(
        &catalog,
        &owner_commit.action_kind,
        owner_commit.action_id,
        &owner_commit.input,
        owner_commit.required_grant.clone(),
    );
    let mut executor = DraftToolExecutor::new(&mut manager, &evidence, &catalog, attempt, 160)
        .with_research_grounding_sources(&grounding)
        .with_research_audit_only(true);
    let owner_result = controller.run(&owner_commit, &mut executor, 160).unwrap();
    assert_eq!(owner_result.observation.status, ActionStatus::Passed);
    assert_eq!(
        fs::read_to_string(project.join("research.json")).unwrap(),
        original
    );
    assert!(
        owner_result
            .observation
            .output
            .get("research_grounding")
            .is_none()
    );
    let audit_sha: Sha256Digest = owner_result
        .observation
        .summary
        .rsplit(": ")
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let receipt = evidence.verify(audit_sha).unwrap();
    let audit: Value = serde_json::from_slice(
        &evidence
            .read_verified(audit_sha, receipt.bytes, 64 * 1024)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(audit["publication_blocked"], false);
    assert_eq!(audit["model_content_rewritten"], false);
    assert_eq!(
        audit["artifact_sha256"],
        json!(Sha256Digest::hash(original.as_bytes()))
    );
    assert!(!audit["violations"].as_array().unwrap().is_empty());
}

#[test]
#[allow(clippy::too_many_lines)]
fn interrupted_commit_reconciler_never_publishes_and_settles_only_exact_existing_bytes() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision(Cell::new(Sha256Digest::hash(b"reconciliation revision")));
    let task_id = TaskId::new();
    let mut manager = DraftManager::new(
        task_id,
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("draft manager");
    let begun = manager
        .begin(
            ActionId::new(),
            Sha256Digest::hash(b"reconciliation begin"),
            &local_ai_tools::ProjectPath::parse("reconciled.txt").expect("path"),
            100,
        )
        .expect("begin draft")
        .draft;
    let appended = manager
        .append(
            ActionId::new(),
            Sha256Digest::hash(b"reconciliation append"),
            begun.draft_id,
            begun.version,
            begun.accepted_bytes,
            begun.base_workspace_revision,
            "exact bytes survived interruption\n",
            200,
        )
        .expect("append draft")
        .draft;
    let required_grant = grant("file.write");
    let action = proposal(
        ActionId::new(),
        DRAFT_COMMIT_TOOL,
        json!({
            "draft_id": appended.draft_id,
            "expected_version": appended.version,
            "expected_workspace_revision": appended.base_workspace_revision
        }),
        required_grant.clone(),
        RetrySafety::RequiresReconciliation,
    );
    let attempt = pin(
        &catalog(),
        DRAFT_COMMIT_TOOL,
        action.action_id,
        &action.input,
        required_grant.clone(),
    );
    let request = serde_json::to_value(&action).expect("serialize retained request");
    let request_sha256 = Sha256Digest::hash(
        &serde_json::to_vec(&request).expect("serialize retained request bytes"),
    );
    let ledger_path = control.join("ledger.db");
    let mut ledger = Ledger::open(&ledger_path, 1).expect("ledger");
    assert_eq!(
        ledger
            .prepare_action_with_request(
                action.action_id,
                action.idempotency_key,
                request_sha256,
                action.retry_safety,
                250,
                &request,
            )
            .expect("prepare interrupted commit"),
        ActionPreparation::Ready
    );
    ledger
        .mark_action_running(action.action_id, 250)
        .expect("mark interrupted commit running");
    let mut controller = Controller::new(
        ledger,
        CapabilitySet::new([required_grant]),
        ProducerIdentity {
            adapter: "draft-reconciliation-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let tool_catalog = catalog();
    let mut executor = DraftToolExecutor::new(&mut manager, &evidence, &tool_catalog, attempt, 300);
    assert!(
        controller
            .reconcile_action(action.action_id, &mut executor, 300)
            .is_err(),
        "an absent external effect must remain unresolved"
    );
    assert!(!project.join("reconciled.txt").exists());
    fs::write(
        project.join("reconciled.txt"),
        "exact bytes survived interruption\n",
    )
    .expect("simulate completed external effect");
    let reconciled = controller
        .reconcile_action(action.action_id, &mut executor, 301)
        .expect("reconcile exact existing effect");
    assert!(reconciled.reconciler_was_called);
    assert_eq!(reconciled.observation.status, ActionStatus::Passed);
    assert_eq!(
        reconciled.observation.output["reconciled_after_publication"],
        true
    );
    assert_eq!(reconciled.observation.output["workspace_mutated"], false);
    let replay = controller
        .reconcile_action(action.action_id, &mut executor, 302)
        .expect("replay exact reconciliation");
    assert!(!replay.reconciler_was_called);
    assert_eq!(replay.observation, reconciled.observation);
}

#[test]
fn draft_tools_are_searchable_but_schemas_stay_on_demand_and_reject_spoofed_metadata() {
    let catalog = catalog();
    let search = catalog
        .search(&ToolSearchRequest {
            query: "continue a large staged file edit".to_owned(),
            required_capabilities: vec![capability("file.write")],
            max_results: 3,
        })
        .expect("search catalog");
    assert!(
        search
            .matches
            .iter()
            .any(|result| result.tool.descriptor.name.as_str() == DRAFT_APPEND_TOOL)
    );
    assert_eq!(search.matches.len(), 3);
    let begin = ToolName::parse(DRAFT_BEGIN_TOOL).expect("begin name");
    assert!(
        catalog
            .tool_definition(search.catalog_revision, &begin)
            .is_ok()
    );
    assert!(
        catalog
            .pin_attempt(
                catalog.revision(),
                &begin,
                ActionId::new(),
                &json!({"path": "result.txt", "_draft_recovery": true}),
                vec![grant("file.write")],
                Sha256Digest::hash(b"draft configuration"),
                Sha256Digest::hash(b"candidate isolation"),
            )
            .is_err()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn exact_pinned_draft_actions_run_through_controller_and_false_success_is_settled_failed() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut draft_store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision(Cell::new(Sha256Digest::hash(b"workspace-one")));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut draft_store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("draft manager");
    let catalog = catalog();
    let required_grant = grant("file.write");
    let mut controller = Controller::new(
        Ledger::open(control.join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([required_grant.clone()]),
        ProducerIdentity {
            adapter: "draft-controller-fixture".to_owned(),
            implementation_version: "1".to_owned(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );

    let begin_action = proposal(
        ActionId::new(),
        DRAFT_BEGIN_TOOL,
        json!({"path": "result.txt"}),
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let begun = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &begin_action,
        100,
    );
    assert_eq!(begun.observation.status, ActionStatus::Passed);
    let begun: DraftMutationReceipt =
        serde_json::from_value(begun.observation.output).expect("begin receipt");
    assert!(!project.join("result.txt").exists());

    let append_action = proposal(
        ActionId::new(),
        DRAFT_APPEND_TOOL,
        json!({
            "draft_id": begun.draft.draft_id,
            "expected_version": begun.draft.version,
            "expected_offset": begun.draft.accepted_bytes,
            "expected_workspace_revision": begun.draft.base_workspace_revision,
            "text": "fn main() { println!(\"héllo 🦀\"); }\n"
        }),
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let appended = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &append_action,
        200,
    );
    assert_eq!(appended.observation.status, ActionStatus::Passed);
    let appended: DraftMutationReceipt =
        serde_json::from_value(appended.observation.output).expect("append receipt");
    assert!(!project.join("result.txt").exists());
    let continuation = appended
        .continuation_tail
        .as_ref()
        .expect("append returns an authoritative continuation tail");
    assert_eq!(continuation.draft, appended.draft);
    assert_eq!(continuation.total_bytes, appended.draft.accepted_bytes);
    assert_eq!(
        continuation.content,
        "fn main() { println!(\"héllo 🦀\"); }\n"
    );
    assert!(!continuation.has_more);

    let unknown_append = proposal(
        ActionId::new(),
        DRAFT_APPEND_TOOL,
        json!({
            "draft_id": DraftId::new(),
            "expected_version": appended.draft.version,
            "expected_offset": appended.draft.accepted_bytes,
            "expected_workspace_revision": appended.draft.base_workspace_revision,
            "text": "must not be redirected to the open draft"
        }),
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let unknown = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &unknown_append,
        250,
    );
    assert_eq!(unknown.observation.status, ActionStatus::Failed);
    assert_eq!(unknown.observation.output["error_code"], "unknown_draft");
    assert_eq!(
        unknown.observation.output["recovery"]["kind"],
        "task_scoped_unknown_draft_recovery_v1"
    );
    assert_eq!(
        unknown.observation.output["recovery"]["open_drafts"][0]["draft_id"],
        json!(appended.draft.draft_id)
    );
    assert_eq!(
        unknown.observation.output["recovery"]["next_tool_call"]["name"],
        "draft.inspect"
    );
    assert_eq!(
        manager.open_drafts().expect("open drafts"),
        vec![appended.draft.clone()]
    );

    let stale_append = proposal(
        ActionId::new(),
        DRAFT_APPEND_TOOL,
        json!({
            "draft_id": appended.draft.draft_id,
            "expected_version": begun.draft.version,
            "expected_offset": appended.draft.accepted_bytes,
            "expected_workspace_revision": appended.draft.base_workspace_revision,
            "text": "model says this succeeded"
        }),
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let rejected = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &stale_append,
        300,
    );
    assert_eq!(rejected.observation.status, ActionStatus::Failed);
    assert_eq!(rejected.observation.output["error_code"], "stale_version");
    evidence
        .verify(
            rejected
                .observation
                .evidence_sha256
                .expect("failure evidence"),
        )
        .expect("retained failure evidence");

    let unnecessary_rebase = proposal(
        ActionId::new(),
        DRAFT_REBASE_TOOL,
        json!({
            "draft_id": appended.draft.draft_id,
            "expected_version": appended.draft.version,
            "expected_workspace_revision": appended.draft.base_workspace_revision
        }),
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let current = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &unnecessary_rebase,
        350,
    );
    assert_eq!(current.observation.status, ActionStatus::Failed);
    assert_eq!(
        current.observation.output["error_code"],
        "draft_already_current"
    );
    assert_eq!(current.observation.output["recoverable"], true);
    assert!(!project.join("result.txt").exists());
    let replay = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &unnecessary_rebase,
        360,
    );
    assert!(!replay.executor_was_called);
    assert_eq!(replay.observation, current.observation);

    let commit_action = proposal(
        ActionId::new(),
        DRAFT_COMMIT_TOOL,
        json!({
            "draft_id": appended.draft.draft_id,
            "expected_version": appended.draft.version,
            "expected_workspace_revision": appended.draft.base_workspace_revision
        }),
        required_grant,
        RetrySafety::RequiresReconciliation,
    );
    let committed = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &commit_action,
        400,
    );
    assert_eq!(committed.observation.status, ActionStatus::Passed);
    let committed: DraftMutationReceipt =
        serde_json::from_value(committed.observation.output).expect("commit receipt");
    assert!(committed.workspace_mutated);
    assert_eq!(
        fs::read_to_string(project.join("result.txt")).expect("committed source"),
        "fn main() { println!(\"héllo 🦀\"); }\n"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn draft_commit_refreshes_revision_bound_project_context_in_the_same_settlement() {
    shared_project_publication(false, false);
}

#[test]
fn draft_publication_refreshes_unrelated_peer_changes() {
    shared_project_publication(true, false);
}

#[test]
fn draft_publication_preserves_peer_target_changes() {
    shared_project_publication(true, true);
}

#[allow(clippy::too_many_lines)]
fn shared_project_publication(peer_change: bool, target_conflict: bool) {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    fs::write(project.join("base.rs"), "pub fn base() {}\n").expect("base source");
    let project_state = control.join("project-context.sqlite3");
    let project_id = local_ai_core::ProjectId::new();
    let mut project_catalog = ProjectCatalog::open(
        &project_state,
        project_id,
        &project,
        ProjectIndexLimits::default(),
        "2026-08-24T15:00:00-07:00",
    )
    .expect("project catalog");
    project_catalog
        .refresh("2026-08-24T15:00:00-07:00")
        .expect("initial project refresh");
    let initial_revision = project_catalog
        .current_snapshot()
        .expect("snapshot")
        .expect("current")
        .workspace_revision;
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut draft_store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let mut settlement_project_catalog = ProjectCatalog::open(
        &project_state,
        project_id,
        &project,
        ProjectIndexLimits::default(),
        "2026-08-24T15:00:01-07:00",
    )
    .expect("second checked project catalog");
    let revision = ProjectRevision(&project_catalog);
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut draft_store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("draft manager");
    let catalog = catalog();
    let required_grant = grant("file.write");
    let mut controller = Controller::new(
        Ledger::open(control.join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([required_grant.clone()]),
        ProducerIdentity {
            adapter: "draft-project-context-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let begin_action = proposal(
        ActionId::new(),
        DRAFT_BEGIN_TOOL,
        json!({"path": "generated.rs"}),
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let begun = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &begin_action,
        100,
    );
    let begun: DraftMutationReceipt =
        serde_json::from_value(begun.observation.output).expect("begin receipt");
    let append_action = proposal(
        ActionId::new(),
        DRAFT_APPEND_TOOL,
        json!({
            "draft_id": begun.draft.draft_id,
            "expected_version": begun.draft.version,
            "expected_offset": begun.draft.accepted_bytes,
            "expected_workspace_revision": begun.draft.base_workspace_revision,
            "text": "pub fn generated() {}\n"
        }),
        required_grant.clone(),
        RetrySafety::Idempotent,
    );
    let appended = execute(
        &mut controller,
        &mut manager,
        &evidence,
        &catalog,
        &append_action,
        200,
    );
    let appended: DraftMutationReceipt =
        serde_json::from_value(appended.observation.output).expect("append receipt");
    let commit_action = proposal(
        ActionId::new(),
        DRAFT_COMMIT_TOOL,
        json!({
            "draft_id": appended.draft.draft_id,
            "expected_version": appended.draft.version,
            "expected_workspace_revision": appended.draft.base_workspace_revision
        }),
        required_grant,
        RetrySafety::RequiresReconciliation,
    );
    let attempt = pin(
        &catalog,
        DRAFT_COMMIT_TOOL,
        commit_action.action_id,
        &commit_action.input,
        commit_action.required_grant.clone(),
    );
    if peer_change {
        fs::write(project.join("peer-note.md"), "Another agent's completed work\n")
            .expect("peer changes shared project");
    }
    if target_conflict {
        fs::write(project.join("generated.rs"), "pub fn peer_owned() {}\n")
            .expect("peer creates the same target after draft began");
    }
    let settled = {
        let mut executor = DraftToolExecutor::new_with_project_catalog(
            &mut manager,
            &evidence,
            &catalog,
            attempt,
            300,
            &mut settlement_project_catalog,
            "2026-08-24T15:01:00-07:00",
        );
        controller
            .run(&commit_action, &mut executor, 300)
            .expect("settled commit")
    };
    if target_conflict {
        assert_eq!(settled.observation.status, ActionStatus::Failed);
        assert_eq!(settled.observation.output["error_code"], "target_preimage_changed");
        assert_eq!(fs::read_to_string(project.join("generated.rs")).unwrap(),
            "pub fn peer_owned() {}\n");
        return;
    }
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(
        settled.observation.output["project_refresh"]["project_context_current"],
        true
    );
    let created = settled.observation.output["project_refresh"]["created_paths"].as_array().unwrap();
    assert!(created.contains(&json!("generated.rs")));
    if peer_change { assert!(created.contains(&json!("peer-note.md"))); }
    assert_eq!(
        fs::read_to_string(project.join("generated.rs")).expect("published"),
        "pub fn generated() {}\n"
    );
    let current = project_catalog
        .current_snapshot()
        .expect("snapshot")
        .expect("current");
    assert_ne!(current.workspace_revision, initial_revision);
    assert!(current.files.iter().any(|file| file.path == "generated.rs"));
}
