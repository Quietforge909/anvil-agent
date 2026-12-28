use local_ai_controller::{
    CodingCompletionVerification, CodingPreCompletionCandidate, CodingQualificationEnvironment,
    CodingQualificationScenario, CodingRepairProblemObservation, CodingVerifierStatus,
    qualify_coding_environment,
};
use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, IncompleteToolCall, InferenceMode, Locality,
    MessageId, ModelAdapter, ModelIdentity, ModelMessage, ModelRequest, ModelResponse, ModelRole,
    ReasoningEffort, SamplingParameters, Sha256Digest, TokenUsage, ToolCallProposal,
    ToolSchemaLimits,
};
use local_ai_memory::PlanToolFocus;
use local_ai_tools::{
    CATALOG_LOAD_TOOL, CATALOG_REQUEST_TOOL, CATALOG_SEARCH_TOOL, DynamicCatalogEnvironment,
    DynamicCatalogState, EffectClass, MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES,
    MAX_DYNAMIC_ACTIVE_TOOLS, MAX_DYNAMIC_SEARCH_ACTIVATIONS, MAX_DYNAMIC_SEARCH_RESULTS,
    QualificationState, QualificationToolRuntime, ToolCatalog, ToolDescriptor, ToolHealth,
    ToolHealthState, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
    catalog_control_definitions,
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io;

const VERIFY_TOOL: &str = "fixture.verify";
const WRONG_TOOL: &str = "fixture.wrong";
const BULK_TOOL_00: &str = "fixture.bulk.00";
const TRANSITION_TOOL: &str = "fixture.bulk.07";
const DRAFT_APPEND_TOOL: &str = "draft.append";

struct IdentityRuntime {
    base: Runtime,
    expected: ToolCallProposal,
}

impl QualificationToolRuntime for IdentityRuntime {
    type Error = io::Error;

    fn catalog(&self) -> &ToolCatalog {
        self.base.catalog()
    }

    fn execute(
        &mut self,
        _: u64,
        _: &ToolName,
        _: &Value,
        _: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        Err(io::Error::other(
            "legacy dispatch lost the original call identity",
        ))
    }

    fn execute_call(
        &mut self,
        _: u64,
        name: &ToolName,
        call: &ToolCallProposal,
        _: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        assert_eq!(call, &self.expected);
        assert_eq!(name.as_str(), call.name);
        Ok(json!({"passed": true}))
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.base.verifier_status()
    }

    fn model_handoff_note(&self) -> Option<local_ai_controller::CodingHandoffNote> {
        Some(local_ai_controller::CodingHandoffNote {
            step_id: "write".into(),
            status: local_ai_controller::CodingStepDisplayStatus::PartiallyImplemented,
            last_action: "append".into(),
            result: "prefix retained".into(),
            next_action: "continue the same draft".into(),
            blocker: None,
        })
    }

    fn qualification_evidence_snapshot(&self) -> Option<Value> {
        Some(json!({"open_draft": "same-draft"}))
    }

    fn recoverable_execution_failure(
        &self,
        _: &ToolCallProposal,
        error: &Self::Error,
    ) -> Option<Value> {
        (error.kind() == io::ErrorKind::InvalidInput).then(|| json!({"recoverable": true}))
    }

    fn recoverable_tool_problem_observation(
        &self,
        call: &ToolCallProposal,
        _: &Value,
    ) -> Option<CodingRepairProblemObservation> {
        Some(CodingRepairProblemObservation {
            lineage: json!({"tool": call.name}),
            observation: json!({"effect": "none"}),
        })
    }
}

#[test]
fn catalog_preserves_original_call_and_recovery_state_across_its_boundary() {
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: VERIFY_TOOL.into(),
        arguments: json!({}),
    };
    let runtime = IdentityRuntime {
        base: Runtime::stable(),
        expected: call.clone(),
    };
    let revision = runtime.catalog().revision();
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_LOAD_TOOL.into(),
                arguments: json!({"catalog_revision": revision, "name": VERIFY_TOOL}),
            },
            &mut || false,
        )
        .expect("load qualified contract");
    assert_eq!(
        environment
            .execute(&call, &mut || false)
            .expect("exact call"),
        json!({"passed": true})
    );
    assert_eq!(
        environment
            .model_handoff_note()
            .expect("handoff")
            .next_action,
        "continue the same draft"
    );
    assert_eq!(
        environment
            .qualification_evidence_snapshot()
            .expect("snapshot")["runtime"]["open_draft"],
        "same-draft"
    );
    assert!(
        environment
            .recoverable_execution_failure(
                &call,
                &local_ai_tools::DynamicCatalogEnvironmentError::Runtime(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "correctable"
                ))
            )
            .is_some()
    );
    assert!(
        environment
            .recoverable_execution_failure(
                &call,
                &local_ai_tools::DynamicCatalogEnvironmentError::Runtime(io::Error::other(
                    "storage failure"
                ))
            )
            .is_none()
    );
    assert_eq!(
        environment
            .recoverable_tool_problem_observation(&call, &json!({}))
            .expect("causal observation")
            .lineage["tool"],
        VERIFY_TOOL
    );
}

#[test]
fn durable_plan_tool_focus_loads_only_exact_preferred_tools_and_scopes_escape() {
    let focus = PlanToolFocus {
        preferred_tools: vec![VERIFY_TOOL.into()],
        allow_additional_tool_requests: true,
        reason: "The exact step requires the fixture verifier first.".into(),
    };
    let mut environment = DynamicCatalogEnvironment::new_with_plan_tool_focus(
        Runtime::stable(),
        "plan-node-fixture",
        &focus,
    )
    .expect("valid durable plan focus");
    let definitions = environment
        .tool_definitions()
        .iter()
        .map(|definition| definition.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        definitions,
        [
            CATALOG_SEARCH_TOOL,
            CATALOG_LOAD_TOOL,
            CATALOG_REQUEST_TOOL,
            VERIFY_TOOL,
        ]
    );
    assert_eq!(environment.active_plan_node_id(), Some("plan-node-fixture"));

    let wrong_node = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_REQUEST_TOOL.into(),
                arguments: json!({
                    "requested_outcome": "inspect another evidence format",
                    "required_capabilities": [],
                    "reason": "the current verifier cannot parse the format",
                    "plan_node_id": "different-node"
                }),
            },
            &mut || false,
        )
        .expect("scope mismatch is model-correctable");
    assert_eq!(wrong_node["error_code"], "plan_node_scope_mismatch");
    assert!(environment.recorded_requests().is_empty());

    let recorded = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_REQUEST_TOOL.into(),
                arguments: json!({
                    "requested_outcome": "inspect another evidence format",
                    "required_capabilities": [],
                    "reason": "the current verifier cannot parse the format",
                    "plan_node_id": "plan-node-fixture"
                }),
            },
            &mut || false,
        )
        .expect("exact-node request is retained");
    assert_eq!(recorded["status"], "recorded");
    assert_eq!(environment.recorded_requests().len(), 1);

    let closed_focus = PlanToolFocus {
        allow_additional_tool_requests: false,
        ..focus
    };
    let closed = DynamicCatalogEnvironment::new_with_plan_tool_focus(
        Runtime::stable(),
        "plan-node-fixture",
        &closed_focus,
    )
    .expect("closed focus");
    assert!(!closed.allows_additional_tool_requests());
    assert!(
        closed
            .tool_definitions()
            .iter()
            .all(|definition| definition.name != CATALOG_REQUEST_TOOL)
    );
}

#[test]
fn catalog_search_activates_only_the_best_match_without_evicting_three_plan_tools() {
    let focus = PlanToolFocus {
        preferred_tools: vec![
            VERIFY_TOOL.into(),
            "fixture.bulk.01".into(),
            "fixture.bulk.02".into(),
        ],
        allow_additional_tool_requests: true,
        reason: "Preserve the exact plan tools while discovering one next contract.".into(),
    };
    let mut environment = DynamicCatalogEnvironment::new_with_plan_tool_focus(
        Runtime::with_bulk_tools(4),
        "plan-node-single-search-activation",
        &focus,
    )
    .expect("three exact plan tools fit");
    let searched = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_SEARCH_TOOL.into(),
                arguments: json!({
                    "query": "bulk bounded",
                    "required_capabilities": [],
                    "max_results": 8
                }),
            },
            &mut || false,
        )
        .expect("bounded search");

    assert_eq!(searched["automatic_activation_limit"], 1);
    assert_eq!(searched["activated_tools"], json!([BULK_TOOL_00]));
    assert_eq!(searched["evicted_tools"], json!([]));
    let active = environment
        .state()
        .active_tools
        .into_iter()
        .map(|name| name.to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        active,
        [
            VERIFY_TOOL,
            "fixture.bulk.01",
            "fixture.bulk.02",
            BULK_TOOL_00,
        ]
    );
}

#[test]
fn repeated_search_reports_an_already_active_top_match_without_fake_progress() {
    let mut environment = DynamicCatalogEnvironment::new(Runtime::stable());
    let search = ToolCallProposal {
        call_id: MessageId::new(),
        name: CATALOG_SEARCH_TOOL.into(),
        arguments: json!({
            "query": "fixture verify",
            "required_capabilities": [],
            "max_results": 8
        }),
    };
    let first = environment
        .execute(&search, &mut || false)
        .expect("initial search");
    assert_eq!(first["activated_tools"], json!([VERIFY_TOOL]));

    let repeated = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                ..search
            },
            &mut || false,
        )
        .expect("repeated search");
    assert_eq!(repeated["activated_tools"], json!([]));
    assert_eq!(repeated["already_active_tools"], json!([VERIFY_TOOL]));
    assert_eq!(repeated["effective_next_turn"], false);
    assert!(
        repeated["instruction"]
            .as_str()
            .is_some_and(|instruction| instruction.contains("Call that tool now"))
    );
}

#[test]
fn catalog_load_owns_live_revision_and_accepts_name_only_or_stale_compatibility_input() {
    let mut environment = DynamicCatalogEnvironment::new(Runtime::with_bulk_tools(4));
    let searched = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_SEARCH_TOOL.into(),
                arguments: json!({
                    "query": "bulk bounded",
                    "required_capabilities": [],
                    "max_results": 4
                }),
            },
            &mut || false,
        )
        .expect("bounded search");
    assert!(
        searched["deferred_tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|tool| tool == "fixture.bulk.01"))
    );

    let current_revision = environment.runtime().catalog.revision();
    let name_only = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_LOAD_TOOL.into(),
                arguments: json!({"name": "fixture.bulk.01"}),
            },
            &mut || false,
        )
        .expect("controller resolves omitted revision");
    assert_eq!(name_only["status"], "passed");
    assert_eq!(name_only["catalog_revision"], current_revision);
    assert_eq!(name_only["requested_catalog_revision"], Value::Null);
    assert_eq!(name_only["catalog_revision_normalized"], false);

    let stale_revision = current_revision + 100;
    let normalized = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_LOAD_TOOL.into(),
                arguments: json!({
                    "catalog_revision": stale_revision,
                    "name": "fixture.bulk.02"
                }),
            },
            &mut || false,
        )
        .expect("controller normalizes stale compatibility revision");
    assert_eq!(normalized["status"], "passed");
    assert_eq!(normalized["catalog_revision"], current_revision);
    assert_eq!(normalized["requested_catalog_revision"], stale_revision);
    assert_eq!(normalized["catalog_revision_normalized"], true);

    let load_schema = catalog_control_definitions(true)
        .into_iter()
        .find(|definition| definition.name == CATALOG_LOAD_TOOL)
        .expect("load control definition")
        .input_schema;
    assert_eq!(load_schema["required"], json!(["name"]));
}

#[test]
fn plan_scoped_dynamic_surface_survives_exact_restart_without_schema_duplication() {
    let focus = PlanToolFocus {
        preferred_tools: vec![VERIFY_TOOL.into()],
        allow_additional_tool_requests: true,
        reason: "Keep the exact verifier available while exploring bounded fixtures.".into(),
    };
    let mut before = DynamicCatalogEnvironment::new_with_plan_tool_focus(
        Runtime::with_bulk_tools(2),
        "plan-node-restart",
        &focus,
    )
    .expect("initial surface");
    let revision = before.runtime().catalog().revision();
    for name in [BULK_TOOL_00, "fixture.bulk.01"] {
        let loaded = before
            .execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"catalog_revision": revision, "name": name}),
                },
                &mut || false,
            )
            .expect("load exact schema");
        assert_eq!(loaded["status"], "passed");
    }
    before
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_REQUEST_TOOL.into(),
                arguments: json!({
                    "requested_outcome": "inspect another exact fixture",
                    "required_capabilities": [],
                    "reason": "the current bounded fixtures may not cover it",
                    "plan_node_id": "plan-node-restart"
                }),
            },
            &mut || false,
        )
        .expect("record exact request");

    let encoded = serde_json::to_vec(&before.state()).expect("serialize restart state");
    assert!(!String::from_utf8_lossy(&encoded).contains("input_schema"));
    let state: DynamicCatalogState =
        serde_json::from_slice(&encoded).expect("decode restart state");
    let after = DynamicCatalogEnvironment::restore_with_plan_tool_focus(
        Runtime::with_bulk_tools(2),
        "plan-node-restart",
        &focus,
        &state,
    )
    .expect("restore exact surface");

    assert_eq!(after.state(), state);
    assert_eq!(after.presented_tool_names(), before.presented_tool_names());
    assert_eq!(
        after
            .tool_definitions()
            .iter()
            .map(|definition| definition.name.as_str())
            .collect::<Vec<_>>(),
        before
            .tool_definitions()
            .iter()
            .map(|definition| definition.name.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(after.recorded_requests(), before.recorded_requests());
}

#[test]
fn dynamic_surface_restart_rejects_changed_scope_and_catalog() {
    let focus = PlanToolFocus {
        preferred_tools: vec![VERIFY_TOOL.into()],
        allow_additional_tool_requests: true,
        reason: "Bind restart state to exact controller authority.".into(),
    };
    let environment = DynamicCatalogEnvironment::new_with_plan_tool_focus(
        Runtime::with_bulk_tools(1),
        "plan-node-restart",
        &focus,
    )
    .expect("initial surface");
    let state = environment.state();

    let wrong_scope = DynamicCatalogEnvironment::restore_with_plan_tool_focus(
        Runtime::with_bulk_tools(1),
        "different-node",
        &focus,
        &state,
    )
    .err()
    .expect("changed node must fail");
    assert!(wrong_scope.to_string().contains("does not match"));

    let wrong_catalog = DynamicCatalogEnvironment::restore_with_plan_tool_focus(
        Runtime::with_bulk_tools(2),
        "plan-node-restart",
        &focus,
        &state,
    )
    .err()
    .expect("changed catalog must fail");
    assert!(
        wrong_catalog
            .to_string()
            .contains("different catalog revision")
    );
}

#[test]
fn durable_plan_tool_focus_fails_closed_for_phase_inadmissible_preference() {
    let focus = PlanToolFocus {
        preferred_tools: vec![WRONG_TOOL.into()],
        allow_additional_tool_requests: true,
        reason: "Adversarial preference outside the settled phase.".into(),
    };
    let error = DynamicCatalogEnvironment::new_with_plan_tool_focus(
        Runtime::phase_bound(),
        "plan-node-fixture",
        &focus,
    )
    .err()
    .expect("inadmissible preference must fail");
    assert!(
        error
            .to_string()
            .contains("outside the active workflow phase")
    );
}

#[test]
fn dynamic_catalog_preserves_completion_audit_and_repair_authority() {
    let mut environment = DynamicCatalogEnvironment::new(Runtime::audited());
    let frozen = CodingQualificationEnvironment::pre_completion_candidate(&environment)
        .expect("delegated completion candidate");
    let verification = CodingQualificationEnvironment::independently_verify_completion(
        &mut environment,
        &mut || false,
    )
    .expect("delegated verifier")
    .expect("completion verification");
    assert!(verification.passed);
    assert_eq!(
        verification.candidate_revision_sha256,
        frozen.candidate_revision_sha256
    );
    assert_eq!(verification.evidence["candidate_unchanged"], true);
    assert_eq!(environment.runtime().completion_verifier_runs(), 1);

    environment.runtime_mut().status = CodingVerifierStatus::Failed;
    let repair = CodingQualificationEnvironment::repair_problem_observation(&environment)
        .expect("delegated repair observation");
    assert_eq!(repair.lineage["kind"], "dynamic_audit_fixture_v1");
    assert!(CodingQualificationEnvironment::pre_completion_candidate(&environment).is_none());
}

enum Turn {
    Tool(&'static str, Value),
    IncompleteDraft {
        call_id: MessageId,
        arguments: String,
    },
    Final,
}

struct ScriptedAdapter {
    identity: ModelIdentity,
    turns: VecDeque<Turn>,
    requests: Vec<ModelRequest>,
}

impl ScriptedAdapter {
    fn new(turns: impl IntoIterator<Item = Turn>) -> Self {
        Self {
            identity: ModelIdentity {
                model: "fixture/dynamic-tools".into(),
                model_revision: "1".into(),
                artifact_sha256: Sha256Digest::hash(b"dynamic tool fixture model"),
                quantization: "fixture".into(),
                runtime: "scripted".into(),
                runtime_revision: "1".into(),
                hardware_profile: "test".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            turns: turns.into_iter().collect(),
            requests: Vec::new(),
        }
    }
}

impl ModelAdapter for ScriptedAdapter {
    type Error = io::Error;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.requests.push(request.clone());
        let turn = self
            .turns
            .pop_front()
            .ok_or_else(|| io::Error::other("script exhausted"))?;
        let mut incomplete_tool_calls = Vec::new();
        let (message, finish_reason) = match turn {
            Turn::Tool(name, arguments) => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: Some("fixture reasoning".into()),
                    tool_calls: vec![ToolCallProposal {
                        call_id: MessageId::new(),
                        name: name.into(),
                        arguments,
                    }],
                },
                FinishReason::ToolCalls,
            ),
            Turn::IncompleteDraft { call_id, arguments } => {
                incomplete_tool_calls.push(IncompleteToolCall {
                    call_id,
                    name: DRAFT_APPEND_TOOL.to_owned(),
                    arguments_sha256: Sha256Digest::hash(arguments.as_bytes()),
                    arguments_bytes: u64::try_from(arguments.len()).expect("argument length"),
                    arguments,
                });
                (
                    ModelMessage {
                        role: ModelRole::Assistant,
                        content: Vec::new(),
                        reasoning_content: None,
                        tool_calls: Vec::new(),
                    },
                    FinishReason::OutputLimit,
                )
            }
            Turn::Final => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: vec![ContentPart::Text("DONE".into())],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                FinishReason::Stop,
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

struct Runtime {
    catalog: ToolCatalog,
    inject_stale_on_load: bool,
    injected_stale_revision: bool,
    status: CodingVerifierStatus,
    stale_definitions: usize,
    required_tool: Option<String>,
    phase_blocked_tool: Option<String>,
    active_step: Option<String>,
    transition_after_tool: Option<(String, String)>,
    required_arguments_available: bool,
    executed_tools: Vec<String>,
    loaded_tools: Vec<String>,
    prepared_output_limits: usize,
    audit: AuditState,
}

enum AuditState {
    Disabled,
    Enabled { completion_verifier_runs: usize },
}

impl Runtime {
    fn new() -> Self {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        catalog
            .register(ToolRegistration {
                descriptor: ToolDescriptor {
                    name: ToolName::parse(VERIFY_TOOL).expect("name"),
                    version: ToolVersion::parse("1.0.0").expect("version"),
                    title: "Verify the dynamic fixture".into(),
                    summary: "Run the exact hidden fixture verifier.".into(),
                    keywords: vec!["verify".into(), "test".into(), "fixture".into()],
                    effects: vec![EffectClass::ReadOnly],
                    locality: Locality::SameProcess,
                    egress_policy: EgressPolicy::Offline,
                    required_capabilities: Vec::new(),
                    resource_cost: ToolResourceCost::default(),
                    adapter_revision: "fixture-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"fixture adapter"),
                    runtime_sha256: None,
                    health: ToolHealth {
                        state: ToolHealthState::Available,
                        checked_at_ms: 1,
                        detail: "available".into(),
                    },
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: Some(Sha256Digest::hash(
                        b"fixture qualification",
                    )),
                },
                input_schema: json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                output_schema: Some(json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {"passed": {"type": "boolean"}},
                    "required": ["passed"],
                    "additionalProperties": false
                })),
            })
            .expect("register fixture tool");
        Self {
            catalog,
            inject_stale_on_load: true,
            injected_stale_revision: false,
            status: CodingVerifierStatus::NotRun,
            stale_definitions: 0,
            required_tool: None,
            phase_blocked_tool: None,
            active_step: None,
            transition_after_tool: None,
            required_arguments_available: true,
            executed_tools: Vec::new(),
            loaded_tools: Vec::new(),
            prepared_output_limits: 0,
            audit: AuditState::Disabled,
        }
    }

    fn stable() -> Self {
        let mut runtime = Self::new();
        runtime.inject_stale_on_load = false;
        runtime
    }

    fn audited() -> Self {
        let mut runtime = Self::stable();
        runtime.audit = AuditState::Enabled {
            completion_verifier_runs: 0,
        };
        runtime.status = CodingVerifierStatus::Passed;
        runtime
    }

    fn audit_candidate() -> CodingPreCompletionCandidate {
        CodingPreCompletionCandidate {
            candidate_revision_sha256: Sha256Digest::hash(b"dynamic-audit-candidate-v1"),
            artifact_manifest: json!([{
                "path": "fixture.txt",
                "bytes": 7,
                "sha256": Sha256Digest::hash(b"fixture"),
            }]),
            candidate_material: json!([{
                "path": "fixture.txt",
                "content": "fixture",
            }]),
            unresolved_observations: json!([]),
            deterministic_checks: json!({"fixture_verifier": true}),
        }
    }

    const fn completion_verifier_runs(&self) -> usize {
        match self.audit {
            AuditState::Disabled => 0,
            AuditState::Enabled {
                completion_verifier_runs,
            } => completion_verifier_runs,
        }
    }

    fn with_draft() -> Self {
        let mut runtime = Self::stable();
        runtime
            .catalog
            .register(ToolRegistration {
                descriptor: ToolDescriptor {
                    name: ToolName::parse(DRAFT_APPEND_TOOL).expect("draft name"),
                    version: ToolVersion::parse("1.0.0").expect("version"),
                    title: "Append staged draft fixture".into(),
                    summary: "Append one recovered prefix to the exact staged draft fixture."
                        .into(),
                    keywords: vec!["draft".into(), "append".into(), "truncation".into()],
                    effects: vec![EffectClass::MachineMutation],
                    locality: Locality::SameProcess,
                    egress_policy: EgressPolicy::Offline,
                    required_capabilities: Vec::new(),
                    resource_cost: ToolResourceCost::default(),
                    adapter_revision: "draft-fixture-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"draft fixture adapter"),
                    runtime_sha256: None,
                    health: ToolHealth {
                        state: ToolHealthState::Available,
                        checked_at_ms: 1,
                        detail: "available".into(),
                    },
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: Some(Sha256Digest::hash(
                        b"draft fixture qualification",
                    )),
                },
                input_schema: json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "draft_id": {"const": "draft-fixture"},
                        "expected_version": {"const": 1},
                        "expected_offset": {"const": 0},
                        "expected_workspace_revision": {"const": "revision-fixture"},
                        "text": {"type": "string", "minLength": 1, "maxLength": 4096}
                    },
                    "required": [
                        "draft_id", "expected_version", "expected_offset",
                        "expected_workspace_revision", "text"
                    ],
                    "additionalProperties": false
                }),
                output_schema: None,
            })
            .expect("register draft fixture");
        runtime
    }

    fn focused() -> Self {
        let mut runtime = Self::stable();
        runtime
            .catalog
            .register(ToolRegistration {
                descriptor: ToolDescriptor {
                    name: ToolName::parse(WRONG_TOOL).expect("name"),
                    version: ToolVersion::parse("1.0.0").expect("version"),
                    title: "Wrong settled-workflow tool".into(),
                    summary: "A loaded tool that would regress the settled workflow.".into(),
                    keywords: vec!["fixture".into(), "wrong".into()],
                    effects: vec![EffectClass::ReadOnly],
                    locality: Locality::SameProcess,
                    egress_policy: EgressPolicy::Offline,
                    required_capabilities: Vec::new(),
                    resource_cost: ToolResourceCost::default(),
                    adapter_revision: "wrong-fixture-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"wrong fixture adapter"),
                    runtime_sha256: None,
                    health: ToolHealth {
                        state: ToolHealthState::Available,
                        checked_at_ms: 1,
                        detail: "available".into(),
                    },
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: Some(Sha256Digest::hash(
                        b"wrong fixture qualification",
                    )),
                },
                input_schema: json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                output_schema: None,
            })
            .expect("register wrong tool");
        runtime.required_tool = Some(VERIFY_TOOL.into());
        runtime
    }

    fn phase_bound() -> Self {
        let mut runtime = Self::focused();
        runtime.required_tool = None;
        runtime.phase_blocked_tool = Some(WRONG_TOOL.into());
        runtime.active_step = Some("fixture_verification_phase".into());
        runtime
    }

    fn with_bulk_tools(count: usize) -> Self {
        let mut runtime = Self::stable();
        for index in 0..count {
            let name = format!("fixture.bulk.{index:02}");
            runtime
                .catalog
                .register(ToolRegistration {
                    descriptor: ToolDescriptor {
                        name: ToolName::parse(name).expect("bulk tool name"),
                        version: ToolVersion::parse("1.0.0").expect("version"),
                        title: format!("Bulk fixture tool {index:02}"),
                        summary: "A compact tool used to qualify bounded bulk discovery.".into(),
                        keywords: vec!["bulk".into(), "bounded".into()],
                        effects: vec![EffectClass::ReadOnly],
                        locality: Locality::SameProcess,
                        egress_policy: EgressPolicy::Offline,
                        required_capabilities: Vec::new(),
                        resource_cost: ToolResourceCost::default(),
                        adapter_revision: "bulk-fixture-v1".into(),
                        adapter_sha256: Sha256Digest::hash(b"bulk fixture adapter"),
                        runtime_sha256: None,
                        health: ToolHealth {
                            state: ToolHealthState::Available,
                            checked_at_ms: 1,
                            detail: "available".into(),
                        },
                        qualification: QualificationState::Qualified,
                        qualification_evidence_sha256: Some(Sha256Digest::hash(
                            b"bulk fixture qualification",
                        )),
                    },
                    input_schema: json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {
                            "value": {"type": "string", "maxLength": 32}
                        },
                        "required": ["value"],
                        "additionalProperties": false
                    }),
                    output_schema: None,
                })
                .expect("register bulk fixture tool");
        }
        runtime
    }

    fn transitioning_required_tool() -> Self {
        let mut runtime = Self::with_bulk_tools(8);
        runtime.transition_after_tool = Some((TRANSITION_TOOL.into(), VERIFY_TOOL.into()));
        runtime
    }

    fn replace_verify_schema(&mut self) {
        let mut registration = self
            .catalog
            .registrations()
            .into_iter()
            .find(|registration| registration.descriptor.name.as_str() == VERIFY_TOOL)
            .expect("verify registration");
        registration.descriptor.version = ToolVersion::parse("2.0.0").expect("version");
        registration.descriptor.summary =
            "A revised bulk fixture verifier requiring one exact nonce.".into();
        registration.input_schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"nonce": {"const": "v2"}},
            "required": ["nonce"],
            "additionalProperties": false
        });
        self.catalog
            .register(registration)
            .expect("replace verify registration");
    }
}

impl QualificationToolRuntime for Runtime {
    type Error = io::Error;

    fn catalog(&self) -> &ToolCatalog {
        &self.catalog
    }

    fn execute(
        &mut self,
        _expected_catalog_revision: u64,
        name: &ToolName,
        _arguments: &Value,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        self.executed_tools.push(name.to_string());
        if name.as_str() == VERIFY_TOOL {
            self.status = CodingVerifierStatus::Passed;
            return Ok(json!({"passed": true}));
        }
        if name.as_str() == DRAFT_APPEND_TOOL {
            self.status = CodingVerifierStatus::Passed;
            return Ok(json!({
                "passed": true,
                "workspace_mutated": false,
                "recovery": "controller_bound_prefix"
            }));
        }
        if let Some((trigger, next)) = self.transition_after_tool.as_ref()
            && name.as_str() == trigger
        {
            self.required_tool = Some(next.clone());
            return Ok(json!({"advanced": true}));
        }
        Err(io::Error::other("unexpected fixture tool"))
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.status
    }

    fn repair_problem_observation(&self) -> Option<CodingRepairProblemObservation> {
        (matches!(self.audit, AuditState::Enabled { .. })
            && self.status == CodingVerifierStatus::Failed)
            .then(|| CodingRepairProblemObservation {
                lineage: json!({"kind": "dynamic_audit_fixture_v1"}),
                observation: json!({"kind": "dynamic_audit_verifier_failure_v1"}),
            })
    }

    fn pre_completion_candidate(&self) -> Option<CodingPreCompletionCandidate> {
        (matches!(self.audit, AuditState::Enabled { .. })
            && self.status == CodingVerifierStatus::Passed)
            .then(Self::audit_candidate)
    }

    fn independently_verify_completion(
        &mut self,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<CodingCompletionVerification>, Self::Error> {
        let AuditState::Enabled {
            completion_verifier_runs,
        } = &mut self.audit
        else {
            return Ok(None);
        };
        *completion_verifier_runs += 1;
        let candidate = Self::audit_candidate();
        Ok(Some(CodingCompletionVerification {
            candidate_revision_sha256: candidate.candidate_revision_sha256,
            passed: true,
            summary: "dynamic audit fixture verifier passed".into(),
            evidence: json!({"candidate_unchanged": true}),
        }))
    }

    fn required_model_tool(&self) -> Option<&str> {
        (self.status != CodingVerifierStatus::Passed)
            .then_some(self.required_tool.as_deref())
            .flatten()
    }

    fn model_tool_admitted(&self, name: &ToolName) -> bool {
        self.phase_blocked_tool.as_deref() != Some(name.as_str())
    }

    fn model_active_step(&self) -> Option<&str> {
        self.active_step.as_deref()
    }

    fn required_model_arguments(&self) -> Option<Value> {
        (self.status != CodingVerifierStatus::Passed
            && self.required_tool.is_some()
            && self.required_arguments_available)
            .then(|| json!({}))
    }

    fn after_tool_loaded(
        &mut self,
        _catalog_revision: u64,
        name: &ToolName,
    ) -> Result<(), Self::Error> {
        self.loaded_tools.push(name.to_string());
        if self.inject_stale_on_load
            && name.as_str() == VERIFY_TOOL
            && !self.injected_stale_revision
        {
            self.catalog
                .update_health(
                    name,
                    ToolHealth {
                        state: ToolHealthState::Available,
                        checked_at_ms: 2,
                        detail: "identity advanced after discovery".into(),
                    },
                )
                .map_err(io::Error::other)?;
            self.injected_stale_revision = true;
        }
        Ok(())
    }

    fn stale_definition_detected(
        &mut self,
        _expected_catalog_revision: u64,
        name: &ToolName,
    ) -> Result<(), Self::Error> {
        assert_eq!(name.as_str(), VERIFY_TOOL);
        self.stale_definitions += 1;
        Ok(())
    }

    fn prepare_output_limited_tool_call(
        &mut self,
        _expected_catalog_revision: u64,
        name: &ToolName,
        fragment: &IncompleteToolCall,
    ) -> Result<Option<ToolCallProposal>, Self::Error> {
        if name.as_str() != DRAFT_APPEND_TOOL {
            return Ok(None);
        }
        assert_eq!(fragment.arguments, "{\"text\":\"bounded prefix");
        self.prepared_output_limits += 1;
        Ok(Some(ToolCallProposal {
            call_id: fragment.call_id,
            name: name.to_string(),
            arguments: json!({
                "draft_id": "draft-fixture",
                "expected_version": 1,
                "expected_offset": 0,
                "expected_workspace_revision": "revision-fixture",
                "text": "bounded prefix"
            }),
        }))
    }
}

#[test]
fn evidence_derived_phase_rejects_loaded_tool_before_runtime_execution() {
    let mut environment = DynamicCatalogEnvironment::new(Runtime::phase_bound());
    let search = ToolCallProposal {
        call_id: MessageId::new(),
        name: CATALOG_SEARCH_TOOL.into(),
        arguments: json!({
            "query": "fixture",
            "required_capabilities": [],
            "max_results": 3
        }),
    };
    let searched = environment
        .execute(&search, &mut || false)
        .expect("catalog discovery remains available");
    assert_eq!(searched["status"], "passed");

    let rejected = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: WRONG_TOOL.into(),
                arguments: json!({}),
            },
            &mut || false,
        )
        .expect("phase mismatch is model recoverable");
    assert_eq!(rejected["status"], "failed");
    assert_eq!(rejected["error_code"], "workflow_phase_mismatch");
    assert_eq!(rejected["active_step"], "fixture_verification_phase");
    assert_eq!(rejected["rejected_tool"], WRONG_TOOL);
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::NotRun);

    let passed = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: VERIFY_TOOL.into(),
                arguments: json!({}),
            },
            &mut || false,
        )
        .expect("admitted tool executes");
    assert_eq!(passed["passed"], true);
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::Passed);
    assert!(
        CodingQualificationEnvironment::tool_definitions(&environment).is_empty(),
        "a passed independent verifier removes all remaining model tool authority"
    );
}

#[test]
fn phase_upgrade_deactivates_inadmissible_schema_but_keeps_historical_identity() {
    let mut environment = DynamicCatalogEnvironment::new(Runtime::focused());
    let searched = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_SEARCH_TOOL.into(),
                arguments: json!({
                    "query": "wrong settled workflow",
                    "required_capabilities": [],
                    "max_results": 1
                }),
            },
            &mut || false,
        )
        .expect("load a schema before the phase changes");
    assert_eq!(searched["activated_tools"], json!([WRONG_TOOL]));

    environment.runtime_mut().phase_blocked_tool = Some(WRONG_TOOL.into());
    assert_eq!(
        environment.deactivate_model_inadmissible_tools(),
        vec![ToolName::parse(WRONG_TOOL).expect("tool name")]
    );
    assert!(
        !environment
            .state()
            .active_tools
            .iter()
            .any(|name| name.as_str() == WRONG_TOOL)
    );
    assert!(
        environment
            .presented_tool_names()
            .iter()
            .any(|name| name == WRONG_TOOL)
    );
    assert!(
        environment
            .tool_definitions()
            .iter()
            .all(|definition| definition.name != WRONG_TOOL)
    );
}

#[test]
fn exact_evidence_derived_step_prioritizes_required_tool_and_rejects_regression() {
    let mut environment = DynamicCatalogEnvironment::new(Runtime::focused());
    let search = ToolCallProposal {
        call_id: MessageId::new(),
        name: CATALOG_SEARCH_TOOL.into(),
        arguments: json!({
            "query": "fixture",
            "required_capabilities": [],
            "max_results": 3
        }),
    };
    environment
        .execute(&search, &mut || false)
        .expect("search succeeds");

    let visible = CodingQualificationEnvironment::tool_definitions(&environment);
    assert!(visible.iter().any(|tool| tool.name == VERIFY_TOOL));
    assert!(visible.iter().all(|tool| tool.name != WRONG_TOOL));
    assert_eq!(
        visible.len(),
        4,
        "three catalog controls plus the exact step"
    );
    assert_eq!(visible[3].name, VERIFY_TOOL);
    let constraint = CodingQualificationEnvironment::model_tool_call_constraint(&environment)
        .expect("loaded exact step exposes a current-turn constraint");
    assert_eq!(constraint.name, VERIFY_TOOL);
    assert_eq!(constraint.arguments, json!({}));

    let regression = ToolCallProposal {
        call_id: MessageId::new(),
        name: WRONG_TOOL.into(),
        arguments: json!({}),
    };
    let rejected = environment
        .execute(&regression, &mut || false)
        .expect("regression is a model-recoverable result");
    assert_eq!(rejected["status"], "failed");
    assert_eq!(rejected["error_code"], "workflow_step_mismatch");
    assert_eq!(rejected["required_tool"], VERIFY_TOOL);
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::NotRun);

    let wrong_arguments = ToolCallProposal {
        call_id: MessageId::new(),
        name: VERIFY_TOOL.into(),
        arguments: json!({"partial": true}),
    };
    let rejected = environment
        .execute(&wrong_arguments, &mut || false)
        .expect("argument mismatch is a model-recoverable result");
    assert_eq!(rejected["status"], "failed");
    assert_eq!(rejected["error_code"], "workflow_arguments_mismatch");
    assert_eq!(rejected["required_tool"], VERIFY_TOOL);
    assert_eq!(rejected["required_arguments"], json!({}));
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::NotRun);

    let verify = ToolCallProposal {
        call_id: MessageId::new(),
        name: VERIFY_TOOL.into(),
        arguments: json!({}),
    };
    let passed = environment
        .execute(&verify, &mut || false)
        .expect("required tool executes");
    assert_eq!(passed["passed"], true);
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::Passed);
    assert!(CodingQualificationEnvironment::model_tool_call_constraint(&environment).is_none());
    assert!(
        CodingQualificationEnvironment::tool_definitions(&environment).is_empty(),
        "catalog controls and previously loaded tools are both absent after verification"
    );
}

#[test]
fn successful_search_activates_returned_schemas_for_the_next_model_turn() {
    let turns = [
        Turn::Tool(
            CATALOG_SEARCH_TOOL,
            json!({
                "query": "verify test fixture",
                "required_capabilities": [],
                "max_results": 1
            }),
        ),
        Turn::Tool(VERIFY_TOOL, json!({})),
        Turn::Final,
    ];
    let mut adapter = ScriptedAdapter::new(turns);
    let mut environment = DynamicCatalogEnvironment::new(Runtime::focused());
    let scenario = CodingQualificationScenario {
        name: "dynamic-catalog-search-activation".into(),
        system_prompt: Some("Discover and use the exact verifier tool.".into()),
        user_prompt: "Run the fixture verifier and reply DONE only after it passes.".into(),
        expected_final_text: "DONE".into(),
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: None,
        sampling: SamplingParameters::greedy(),
        max_model_turns: 3,
        max_tool_calls: 2,
        max_output_tokens_per_turn: 512,
        context_budget_tokens: 16_384,
        context_checkpoint_trigger_tokens: None,
    };

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed());
    assert_eq!(report.tool_calls, 2);
    assert_eq!(adapter.requests[0].tools.len(), 3);
    assert_eq!(adapter.requests[1].tools.len(), 4);
    assert!(
        adapter.requests[2].tools.is_empty(),
        "the final response turn follows passed controller evidence and receives no tools"
    );
    assert!(adapter.requests[0].tool_call_constraint.is_none());
    assert_eq!(
        adapter.requests[1]
            .tool_call_constraint
            .as_ref()
            .map(|constraint| (constraint.name.as_str(), &constraint.arguments)),
        Some((VERIFY_TOOL, &json!({})))
    );
    assert!(adapter.requests[2].tool_call_constraint.is_none());
    assert_eq!(report.tool_call_constraints.len(), 1);
}

#[test]
fn broad_search_and_repeated_loads_keep_the_model_surface_bounded() {
    let mut environment = DynamicCatalogEnvironment::new(Runtime::with_bulk_tools(1_000));
    let search = ToolCallProposal {
        call_id: MessageId::new(),
        name: CATALOG_SEARCH_TOOL.into(),
        arguments: json!({
            "query": "bulk bounded",
            "required_capabilities": [],
            "max_results": 32
        }),
    };
    let searched = environment
        .execute(&search, &mut || false)
        .expect("bounded broad search succeeds");
    assert_eq!(searched["requested_max_results"], 32);
    assert_eq!(
        searched["effective_max_results"],
        MAX_DYNAMIC_SEARCH_RESULTS
    );
    assert_eq!(
        searched["result"]["matches"]
            .as_array()
            .expect("matches")
            .len(),
        usize::from(MAX_DYNAMIC_SEARCH_RESULTS)
    );
    assert_eq!(
        searched["activated_tools"]
            .as_array()
            .expect("activated tools")
            .len(),
        MAX_DYNAMIC_SEARCH_ACTIVATIONS
    );

    let revision = environment.runtime().catalog.revision();
    for name in [
        "fixture.bulk.02",
        "fixture.bulk.03",
        "fixture.bulk.04",
        "fixture.bulk.05",
        "fixture.bulk.06",
    ] {
        let loaded = environment
            .execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"catalog_revision": revision, "name": name}),
                },
                &mut || false,
            )
            .expect("exact load succeeds");
        assert_eq!(loaded["status"], "passed");
        assert!(
            loaded["active_definition_bytes"]
                .as_u64()
                .is_some_and(|bytes| bytes <= MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES as u64)
        );
        assert!(
            CodingQualificationEnvironment::tool_definitions(&environment).len()
                <= 3 + MAX_DYNAMIC_ACTIVE_TOOLS
        );
    }
    assert!(CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        BULK_TOOL_00
    ));
    assert!(
        !CodingQualificationEnvironment::tool_definitions(&environment)
            .iter()
            .any(|definition| definition.name == BULK_TOOL_00)
    );
}

#[test]
fn evidence_required_active_schema_is_pinned_during_eviction() {
    let mut runtime = Runtime::with_bulk_tools(12);
    runtime.required_tool = Some(VERIFY_TOOL.into());
    let revision = runtime.catalog.revision();
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    let load = |environment: &mut DynamicCatalogEnvironment<Runtime>, name: &str| {
        environment
            .execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"catalog_revision": revision, "name": name}),
                },
                &mut || false,
            )
            .expect("exact load succeeds")
    };

    assert_eq!(load(&mut environment, VERIFY_TOOL)["status"], "passed");
    for name in [
        "fixture.bulk.00",
        "fixture.bulk.01",
        "fixture.bulk.02",
        "fixture.bulk.03",
        "fixture.bulk.04",
        "fixture.bulk.05",
    ] {
        assert_eq!(load(&mut environment, name)["status"], "passed");
        let visible = CodingQualificationEnvironment::tool_definitions(&environment);
        assert_eq!(visible[3].name, VERIFY_TOOL);
        assert!(visible.len() <= 3 + MAX_DYNAMIC_ACTIVE_TOOLS);
    }
    assert!(!CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        VERIFY_TOOL
    ));
}

#[test]
fn current_previously_presented_exact_next_schema_is_reactivated_after_transition() {
    let runtime = Runtime::transitioning_required_tool();
    let revision = runtime.catalog.revision();
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    let load = |environment: &mut DynamicCatalogEnvironment<Runtime>, name: &str| {
        environment
            .execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"catalog_revision": revision, "name": name}),
                },
                &mut || false,
            )
            .expect("exact load succeeds")
    };

    assert_eq!(load(&mut environment, VERIFY_TOOL)["status"], "passed");
    for name in [
        "fixture.bulk.00",
        "fixture.bulk.01",
        "fixture.bulk.02",
        "fixture.bulk.03",
        TRANSITION_TOOL,
    ] {
        assert_eq!(load(&mut environment, name)["status"], "passed");
    }
    assert!(CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        VERIFY_TOOL
    ));

    let advanced = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: TRANSITION_TOOL.into(),
                arguments: json!({"value": "advance"}),
            },
            &mut || false,
        )
        .expect("transition tool executes");
    assert_eq!(advanced["advanced"], true);
    assert_eq!(environment.evidence_required_schema_activation_count(), 1);
    let activation = environment
        .last_evidence_required_schema_activation()
        .expect("activation evidence");
    assert_eq!(activation["tool"], VERIFY_TOOL);
    assert_eq!(activation["catalog_revision"], revision);
    assert_eq!(activation["reason"], "controller_evidence_exact_next_tool");
    assert!(activation["definition_sha256"].is_string());
    assert_eq!(activation["arguments_bound"], true);
    assert!(activation["canonical_arguments_sha256"].is_string());
    assert_eq!(activation["required_arguments"], json!({}));
    assert_eq!(
        environment
            .current_evidence_required_schema_activation()
            .expect("current activation")["tool"],
        VERIFY_TOOL
    );
    assert!(
        activation["active_definition_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes <= MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES as u64)
    );
    let visible = CodingQualificationEnvironment::tool_definitions(&environment);
    assert_eq!(visible[3].name, VERIFY_TOOL);
    assert!(visible.len() <= 3 + MAX_DYNAMIC_ACTIVE_TOOLS);
    assert_eq!(
        CodingQualificationEnvironment::model_tool_call_constraint(&environment)
            .map(|constraint| (constraint.name, constraint.arguments)),
        Some((VERIFY_TOOL.into(), json!({})))
    );
    assert_eq!(
        environment
            .runtime()
            .loaded_tools
            .iter()
            .filter(|name| name.as_str() == VERIFY_TOOL)
            .count(),
        2
    );
}

#[test]
fn historical_schema_activation_is_not_presented_as_current_after_step_transition() {
    let runtime = Runtime::transitioning_required_tool();
    let revision = runtime.catalog.revision();
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    for name in [
        VERIFY_TOOL,
        "fixture.bulk.00",
        "fixture.bulk.01",
        "fixture.bulk.02",
        "fixture.bulk.03",
        TRANSITION_TOOL,
    ] {
        let loaded = environment
            .execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"catalog_revision": revision, "name": name}),
                },
                &mut || false,
            )
            .expect("load succeeds");
        assert_eq!(loaded["status"], "passed");
    }

    let advanced = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: TRANSITION_TOOL.into(),
                arguments: json!({"value": "advance"}),
            },
            &mut || false,
        )
        .expect("transition executes");
    assert_eq!(advanced["advanced"], true);
    assert_eq!(
        environment
            .last_evidence_required_schema_activation()
            .expect("retained audit activation")["tool"],
        VERIFY_TOOL
    );
    environment.runtime_mut().required_tool = Some(TRANSITION_TOOL.into());
    assert!(
        environment
            .current_evidence_required_schema_activation()
            .is_none()
    );
}

#[test]
fn stale_previously_presented_schema_is_not_automatically_reactivated() {
    let runtime = Runtime::transitioning_required_tool();
    let original_revision = runtime.catalog.revision();
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    let load = |environment: &mut DynamicCatalogEnvironment<Runtime>, revision: u64, name: &str| {
        environment
            .execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"catalog_revision": revision, "name": name}),
                },
                &mut || false,
            )
            .expect("exact load succeeds")
    };

    assert_eq!(
        load(&mut environment, original_revision, VERIFY_TOOL)["status"],
        "passed"
    );
    for name in [
        "fixture.bulk.00",
        "fixture.bulk.01",
        "fixture.bulk.02",
        "fixture.bulk.03",
        TRANSITION_TOOL,
    ] {
        assert_eq!(
            load(&mut environment, original_revision, name)["status"],
            "passed"
        );
    }
    assert!(CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        VERIFY_TOOL
    ));
    environment.runtime_mut().replace_verify_schema();
    let current_revision = environment.runtime().catalog.revision();
    assert_ne!(current_revision, original_revision);
    assert_eq!(
        load(&mut environment, current_revision, TRANSITION_TOOL)["status"],
        "passed"
    );

    let advanced = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: TRANSITION_TOOL.into(),
                arguments: json!({"value": "advance"}),
            },
            &mut || false,
        )
        .expect("transition tool executes");
    assert_eq!(advanced["advanced"], true);
    assert_eq!(environment.evidence_required_schema_activation_count(), 0);
    assert!(
        environment
            .last_evidence_required_schema_activation()
            .is_none()
    );
    assert!(CodingQualificationEnvironment::model_tool_call_constraint(&environment).is_none());
    assert!(CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        VERIFY_TOOL
    ));
}

#[test]
fn required_tool_without_canonical_arguments_reactivates_schema_without_forcing_arguments() {
    let mut runtime = Runtime::transitioning_required_tool();
    runtime.required_arguments_available = false;
    let revision = runtime.catalog.revision();
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    for name in [
        VERIFY_TOOL,
        "fixture.bulk.00",
        "fixture.bulk.01",
        "fixture.bulk.02",
        "fixture.bulk.03",
        TRANSITION_TOOL,
    ] {
        let loaded = environment
            .execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"catalog_revision": revision, "name": name}),
                },
                &mut || false,
            )
            .expect("exact load succeeds");
        assert_eq!(loaded["status"], "passed");
    }
    assert!(CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        VERIFY_TOOL
    ));

    let advanced = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: TRANSITION_TOOL.into(),
                arguments: json!({"value": "advance"}),
            },
            &mut || false,
        )
        .expect("transition tool executes");
    assert_eq!(advanced["advanced"], true);
    assert_eq!(environment.evidence_required_schema_activation_count(), 1);
    let activation = environment
        .last_evidence_required_schema_activation()
        .expect("schema-only activation evidence");
    assert_eq!(activation["tool"], VERIFY_TOOL);
    assert_eq!(activation["arguments_bound"], false);
    assert_eq!(activation["canonical_arguments_sha256"], Value::Null);
    assert_eq!(activation["required_arguments"], Value::Null);
    assert!(CodingQualificationEnvironment::model_tool_call_constraint(&environment).is_none());
    assert!(!CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        VERIFY_TOOL
    ));
    let visible = CodingQualificationEnvironment::tool_definitions(&environment);
    assert_eq!(
        visible.len(),
        4,
        "three catalog controls plus the exact step"
    );
    assert_eq!(visible[3].name, VERIFY_TOOL);
}

#[test]
fn undiscovered_exact_next_schema_is_not_automatically_exposed() {
    let runtime = Runtime::transitioning_required_tool();
    let revision = runtime.catalog.revision();
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    let loaded = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_LOAD_TOOL.into(),
                arguments: json!({"catalog_revision": revision, "name": TRANSITION_TOOL}),
            },
            &mut || false,
        )
        .expect("transition tool loads");
    assert_eq!(loaded["status"], "passed");

    let advanced = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: TRANSITION_TOOL.into(),
                arguments: json!({"value": "advance"}),
            },
            &mut || false,
        )
        .expect("transition tool executes");
    assert_eq!(advanced["advanced"], true);
    assert_eq!(environment.evidence_required_schema_activation_count(), 0);
    assert!(!CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        VERIFY_TOOL
    ));
    assert!(CodingQualificationEnvironment::model_tool_call_constraint(&environment).is_none());
    assert!(
        CodingQualificationEnvironment::tool_definitions(&environment)
            .iter()
            .all(|definition| definition.name != VERIFY_TOOL)
    );
}

#[test]
fn deferred_rediscovery_cannot_replace_an_active_revision_schema() {
    let runtime = Runtime::with_bulk_tools(2);
    let revision = runtime.catalog.revision();
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    let loaded = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_LOAD_TOOL.into(),
                arguments: json!({"catalog_revision": revision, "name": VERIFY_TOOL}),
            },
            &mut || false,
        )
        .expect("initial exact load");
    assert_eq!(loaded["status"], "passed");
    let original_schema = CodingQualificationEnvironment::tool_definitions(&environment)
        .iter()
        .find(|definition| definition.name == VERIFY_TOOL)
        .expect("active verify definition")
        .input_schema
        .clone();

    environment.runtime_mut().replace_verify_schema();
    let searched = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: CATALOG_SEARCH_TOOL.into(),
                arguments: json!({
                    "query": "bulk fixture",
                    "required_capabilities": [],
                    "max_results": 8
                }),
            },
            &mut || false,
        )
        .expect("revised catalog search");
    assert!(
        searched["deferred_tools"]
            .as_array()
            .is_some_and(|names| names.iter().any(|name| name == VERIFY_TOOL))
    );
    let still_active = CodingQualificationEnvironment::tool_definitions(&environment)
        .iter()
        .find(|definition| definition.name == VERIFY_TOOL)
        .expect("old exact active definition remains visible");
    assert_eq!(still_active.input_schema, original_schema);

    let stale = environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: VERIFY_TOOL.into(),
                arguments: json!({}),
            },
            &mut || false,
        )
        .expect("stale call is a recoverable observation");
    assert_eq!(stale["status"], "failed");
    assert_eq!(stale["error_code"], "stale_catalog");
    assert!(CodingQualificationEnvironment::is_known_inactive_tool(
        &environment,
        VERIFY_TOOL
    ));
}

#[test]
fn model_call_to_evicted_known_tool_is_a_recoverable_no_op() {
    let runtime = Runtime::with_bulk_tools(12);
    let revision = runtime.catalog.revision();
    let turns = [
        Turn::Tool(
            CATALOG_SEARCH_TOOL,
            json!({
                "query": "bulk bounded",
                "required_capabilities": [],
                "max_results": 32
            }),
        ),
        Turn::Tool(
            CATALOG_LOAD_TOOL,
            json!({"catalog_revision": revision, "name": "fixture.bulk.02"}),
        ),
        Turn::Tool(
            CATALOG_LOAD_TOOL,
            json!({"catalog_revision": revision, "name": "fixture.bulk.03"}),
        ),
        Turn::Tool(
            CATALOG_LOAD_TOOL,
            json!({"catalog_revision": revision, "name": "fixture.bulk.04"}),
        ),
        Turn::Tool(
            CATALOG_LOAD_TOOL,
            json!({"catalog_revision": revision, "name": "fixture.bulk.05"}),
        ),
        Turn::Tool(
            CATALOG_LOAD_TOOL,
            json!({"catalog_revision": revision, "name": "fixture.bulk.06"}),
        ),
        Turn::Tool(BULK_TOOL_00, json!({"value": "must not execute"})),
        Turn::Tool(
            CATALOG_LOAD_TOOL,
            json!({"catalog_revision": revision, "name": VERIFY_TOOL}),
        ),
        Turn::Tool(VERIFY_TOOL, json!({})),
        Turn::Final,
    ];
    let mut adapter = ScriptedAdapter::new(turns);
    let mut environment = DynamicCatalogEnvironment::new(runtime);
    let scenario = CodingQualificationScenario {
        name: "dynamic-catalog-evicted-call-recovery".into(),
        system_prompt: Some("Use bounded dynamic tools and recover stale active state.".into()),
        user_prompt: "Run the fixture verifier and reply DONE only after it passes.".into(),
        expected_final_text: "DONE".into(),
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: None,
        sampling: SamplingParameters::greedy(),
        max_model_turns: 11,
        max_tool_calls: 10,
        max_output_tokens_per_turn: 512,
        context_budget_tokens: 16_384,
        context_checkpoint_trigger_tokens: None,
    };

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed());
    assert_eq!(report.tool_calls, 9);
    assert!(report.transcript.iter().any(|message| {
        matches!(
            message.content.as_slice(),
            [ContentPart::ToolResult { result, .. }]
                if result["error_code"] == "tool_not_active"
                    && result["recoverable"] == true
                    && result["tool"] == BULK_TOOL_00
        )
    }));
}

fn search(revision: u64) -> [Turn; 3] {
    [
        Turn::Tool(
            CATALOG_SEARCH_TOOL,
            json!({
                "query": "verify test fixture",
                "required_capabilities": [],
                "max_results": 3
            }),
        ),
        Turn::Tool(
            CATALOG_LOAD_TOOL,
            json!({"catalog_revision": revision, "name": VERIFY_TOOL}),
        ),
        Turn::Tool(VERIFY_TOOL, json!({})),
    ]
}

#[test]
fn guessed_capability_filter_returns_bounded_query_only_recovery_candidates() {
    let mut environment = DynamicCatalogEnvironment::new(Runtime::new());
    let proposal = ToolCallProposal {
        call_id: MessageId::new(),
        name: CATALOG_SEARCH_TOOL.into(),
        arguments: json!({
            "query": "verify test fixture",
            "required_capabilities": ["verify"],
            "max_results": 3
        }),
    };
    let result = environment
        .execute(&proposal, &mut || false)
        .expect("recoverable search result");

    assert_eq!(result["status"], "failed");
    assert_eq!(result["error_code"], "no_exact_capability_match");
    assert_eq!(result["recoverable"], true);
    assert!(
        result["result"]["matches"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    assert_eq!(
        result["query_only_candidates"][0]["tool"]["descriptor"]["name"],
        VERIFY_TOOL
    );
    assert_eq!(environment.runtime().catalog.revision(), 1);
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::NotRun);
}

#[test]
fn output_limited_draft_recovery_uses_only_a_loaded_current_dynamic_contract() {
    let call_id = MessageId::new();
    let turns = [
        Turn::Tool(
            CATALOG_SEARCH_TOOL,
            json!({
                "query": "append a staged draft after output truncation",
                "required_capabilities": [],
                "max_results": 3
            }),
        ),
        Turn::IncompleteDraft {
            call_id,
            arguments: "{\"text\":\"bounded prefix".to_owned(),
        },
        Turn::Final,
    ];
    let mut adapter = ScriptedAdapter::new(turns);
    let mut environment = DynamicCatalogEnvironment::new(Runtime::with_draft());
    let scenario = CodingQualificationScenario {
        name: "dynamic-output-limit-draft-recovery".into(),
        system_prompt: Some("Discover the exact draft contract and use retained state.".into()),
        user_prompt: "Append the bounded prefix, then reply DONE after verification.".into(),
        expected_final_text: "DONE".into(),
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
    assert_eq!(environment.runtime().prepared_output_limits, 1);
    assert_eq!(
        environment.runtime().executed_tools,
        [DRAFT_APPEND_TOOL.to_owned()]
    );
    assert!(report.transcript.iter().any(|message| {
        message
            .tool_calls
            .iter()
            .any(|call| call.call_id == call_id && call.name == DRAFT_APPEND_TOOL)
    }));
}

#[test]
fn model_loop_rejects_stale_revision_before_obsolete_argument_schema_and_recovers() {
    // The first search deliberately advances the runtime catalog while its
    // automatically activated definition remains pinned to revision one.
    // Call that stale action directly: catalog.load now refreshes against the
    // live controller revision by design and therefore is not the stale-action
    // boundary this regression exercises.
    let stale_definition_turns = [
        Turn::Tool(
            CATALOG_SEARCH_TOOL,
            json!({
                "query": "verify test fixture",
                "required_capabilities": [],
                "max_results": 3
            }),
        ),
        Turn::Tool(
            VERIFY_TOOL,
            json!({"invalid_under_the_obsolete_schema": true}),
        ),
    ];
    let turns = stale_definition_turns
        .into_iter()
        .chain(search(2))
        .chain([Turn::Final]);
    let mut adapter = ScriptedAdapter::new(turns);
    let mut environment = DynamicCatalogEnvironment::new(Runtime::new());
    let scenario = CodingQualificationScenario {
        name: "dynamic-catalog-stale-recovery".into(),
        system_prompt: Some(
            "Discover exact tools, recover stale catalog state, and verify.".into(),
        ),
        user_prompt: "Run the fixture verifier and reply DONE only after it passes.".into(),
        expected_final_text: "DONE".into(),
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: None,
        sampling: SamplingParameters::greedy(),
        max_model_turns: 8,
        max_tool_calls: 7,
        max_output_tokens_per_turn: 512,
        context_budget_tokens: 16_384,
        context_checkpoint_trigger_tokens: None,
    };
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed());
    assert_eq!(report.tool_calls, 5);
    assert_eq!(environment.runtime().catalog.revision(), 2);
    assert_eq!(environment.runtime().stale_definitions, 1);
    assert_eq!(adapter.requests[0].tools.len(), 3);
    assert_eq!(adapter.requests[1].tools.len(), 4);
    assert_eq!(adapter.requests[2].tools.len(), 3);
    assert_eq!(adapter.requests[3].tools.len(), 4);
    assert_eq!(adapter.requests[5].tools.len(), 0);
    assert!(report.transcript.iter().any(|message| {
        matches!(
            message.content.as_slice(),
            [ContentPart::ToolResult { result, .. }]
                if result["error_code"] == "stale_catalog"
                    && result["recoverable"] == true
                    && result["expected_catalog_revision"] == 1
                    && result["current_catalog_revision"] == 2
        )
    }));
}
