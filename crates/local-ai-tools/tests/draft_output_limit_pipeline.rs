
use local_ai_controller::{
    CodingQualificationScenario, CodingVerifierStatus, qualify_coding_environment,
};
use local_ai_core::{
    ActionId, ContentPart, EgressPolicy, FinishReason, IncompleteToolCall, InferenceMode, Locality,
    MessageId, ModelAdapter, ModelIdentity, ModelMessage, ModelRequest, ModelResponse, ModelRole,
    ReasoningEffort, SamplingParameters, Sha256Digest, TaskId, TokenUsage, ToolCallProposal,
    ToolSchemaLimits,
};
use local_ai_store::{DraftStore, EvidenceStore};
use local_ai_tools::{
    CATALOG_SEARCH_TOOL, DRAFT_APPEND_TOOL, DraftLimits, DraftManager, DraftManagerError,
    DraftToolIdentity, DynamicCatalogEnvironment, NativeProjectFilesystem, PreparedDraftRecovery,
    ProjectPath, QualificationState, QualificationToolRuntime, ToolCatalog, ToolHealth,
    ToolHealthState, ToolName, ToolVersion, WorkspaceRevisionProvider, draft_tool_registrations,
};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::VecDeque;
use std::fs;
use std::io;
use tempfile::tempdir;

struct FixtureRevision(Cell<Sha256Digest>);

impl WorkspaceRevisionProvider for FixtureRevision {
    fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError> {
        Ok(self.0.get())
    }
}

enum Turn {
    Search,
    Incomplete(IncompleteToolCall),
    Final,
}

struct Adapter {
    identity: ModelIdentity,
    turns: VecDeque<Turn>,
}

impl Adapter {
    fn new(fragment: IncompleteToolCall) -> Self {
        Self {
            identity: ModelIdentity {
                model: "fixture/draft-pipeline".to_owned(),
                model_revision: "1".to_owned(),
                artifact_sha256: Sha256Digest::hash(b"draft pipeline fixture"),
                quantization: "fixture".to_owned(),
                runtime: "scripted".to_owned(),
                runtime_revision: "1".to_owned(),
                hardware_profile: "test".to_owned(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            turns: [Turn::Search, Turn::Incomplete(fragment), Turn::Final]
                .into_iter()
                .collect(),
        }
    }
}

impl ModelAdapter for Adapter {
    type Error = io::Error;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        let turn = self
            .turns
            .pop_front()
            .ok_or_else(|| io::Error::other("script exhausted"))?;
        let (message, finish_reason, incomplete_tool_calls) = match turn {
            Turn::Search => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: None,
                    tool_calls: vec![ToolCallProposal {
                        call_id: MessageId::new(),
                        name: CATALOG_SEARCH_TOOL.to_owned(),
                        arguments: json!({
                            "query": "append a large staged file after output truncation",
                            "required_capabilities": [],
                            "max_results": 3
                        }),
                    }],
                },
                FinishReason::ToolCalls,
                Vec::new(),
            ),
            Turn::Incomplete(fragment) => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                FinishReason::OutputLimit,
                vec![fragment],
            ),
            Turn::Final => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: vec![ContentPart::Text("DONE".to_owned())],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                FinishReason::Stop,
                Vec::new(),
            ),
        };
        Ok(ModelResponse {
            request_id: request.request_id,
            model: self.identity.clone(),
            message,
            usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 20,
            },
            finish_reason,
            incomplete_tool_calls,
            retained_reasoning_sha256: None,
        })
    }
}

struct Runtime<'manager, 'resources> {
    catalog: ToolCatalog,
    manager: &'manager mut DraftManager<'resources>,
    pending: Option<PreparedDraftRecovery>,
    status: CodingVerifierStatus,
    prepared_without_effect: bool,
}

impl<'manager, 'resources> Runtime<'manager, 'resources> {
    fn new(manager: &'manager mut DraftManager<'resources>) -> Self {
        let identity = DraftToolIdentity {
            version: ToolVersion::parse("1.0.0").expect("version"),
            adapter_revision: "sqlite-cas-transactional-drafts-v2".to_owned(),
            adapter_sha256: Sha256Digest::hash(b"pipeline draft adapter"),
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(
                b"pipeline draft qualification",
            )),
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
        Self {
            catalog,
            manager,
            pending: None,
            status: CodingVerifierStatus::NotRun,
            prepared_without_effect: false,
        }
    }
}

impl QualificationToolRuntime for Runtime<'_, '_> {
    type Error = io::Error;

    fn catalog(&self) -> &ToolCatalog {
        &self.catalog
    }

    fn execute(
        &mut self,
        expected_catalog_revision: u64,
        name: &ToolName,
        arguments: &Value,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        if expected_catalog_revision != self.catalog.revision()
            || name.as_str() != DRAFT_APPEND_TOOL
        {
            return Err(io::Error::other("unexpected runtime tool"));
        }
        let prepared = self
            .pending
            .take()
            .ok_or_else(|| io::Error::other("missing prepared recovery"))?;
        let call = prepared.tool_call();
        if call.arguments != *arguments {
            return Err(io::Error::other("prepared arguments changed"));
        }
        let receipt = self
            .manager
            .apply_prepared_output_limited_append(
                ActionId::from_uuid(call.call_id.as_uuid()),
                &prepared,
                300,
            )
            .map_err(io::Error::other)?;
        if receipt.appended_bytes == 50_000
            && !receipt.workspace_mutated
            && receipt.recovery.is_some()
        {
            self.status = CodingVerifierStatus::Passed;
        }
        serde_json::to_value(receipt).map_err(io::Error::other)
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.status
    }

    fn prepare_output_limited_tool_call(
        &mut self,
        expected_catalog_revision: u64,
        name: &ToolName,
        fragment: &IncompleteToolCall,
    ) -> Result<Option<ToolCallProposal>, Self::Error> {
        if expected_catalog_revision != self.catalog.revision()
            || name.as_str() != DRAFT_APPEND_TOOL
        {
            return Ok(None);
        }
        let prepared = self
            .manager
            .prepare_output_limited_append(
                FinishReason::OutputLimit,
                std::slice::from_ref(fragment),
            )
            .map_err(io::Error::other)?;
        self.prepared_without_effect = self
            .manager
            .open_drafts()
            .map_err(io::Error::other)?
            .first()
            .is_some_and(|draft| draft.accepted_bytes == 0);
        let call = prepared.tool_call();
        self.pending = Some(prepared);
        Ok(Some(call))
    }
}

#[test]
fn adapter_controller_dynamic_catalog_and_real_draft_store_recover_one_bounded_prefix() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision(Cell::new(Sha256Digest::hash(b"pipeline revision")));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("manager");
    let begun = manager
        .begin(
            ActionId::new(),
            Sha256Digest::hash(b"pipeline begin"),
            &ProjectPath::parse("generated.rs").expect("path"),
            100,
        )
        .expect("begin")
        .draft;
    let raw_arguments = format!("{{\"text\":\"{}", "A".repeat(50_000));
    let fragment = IncompleteToolCall {
        call_id: MessageId::new(),
        name: DRAFT_APPEND_TOOL.to_owned(),
        arguments_sha256: Sha256Digest::hash(raw_arguments.as_bytes()),
        arguments_bytes: u64::try_from(raw_arguments.len()).expect("argument length"),
        arguments: raw_arguments.clone(),
    };
    let mut adapter = Adapter::new(fragment);
    let runtime = Runtime::new(&mut manager);
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    let scenario = CodingQualificationScenario {
        name: "real-draft-output-limit-pipeline".to_owned(),
        system_prompt: Some(
            "Discover exact tools and use only controller-settled state.".to_owned(),
        ),
        user_prompt: "Stage one bounded prefix, then reply DONE after the verifier passes."
            .to_owned(),
        expected_final_text: "DONE".to_owned(),
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: None,
        sampling: SamplingParameters::greedy(),
        max_model_turns: 4,
        max_tool_calls: 3,
        max_output_tokens_per_turn: 512,
        context_budget_tokens: 16_384,
        context_checkpoint_trigger_tokens: None,
    };
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.output_limit_recoveries, 1);
    assert_eq!(report.tool_calls, 2);
    assert!(environment.runtime().prepared_without_effect);
    let staged = environment
        .runtime()
        .manager
        .inspect(begun.draft_id, 0, 16_384)
        .expect("inspect staged prefix");
    assert_eq!(staged.total_bytes, 50_000);
    assert_eq!(staged.content, "A".repeat(16_384));
    assert!(!project.join("generated.rs").exists());
    assert!(
        report.responses[1].incomplete_tool_calls[0]
            .arguments
            .is_empty()
    );
    assert_eq!(
        report.responses[1].incomplete_tool_calls[0].arguments_sha256,
        Sha256Digest::hash(raw_arguments.as_bytes())
    );
}
