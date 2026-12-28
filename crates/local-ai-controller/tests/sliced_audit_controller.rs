use local_ai_controller::{
    CandidateVerification, CandidateVerifier, CodingAuditSourceFile, CodingCompletionVerification,
    CodingContextRoute, CodingPreCompletionAuditResult, CodingPreCompletionCandidate,
    CodingQualificationEnvironment, CodingQualificationFailure, CodingQualificationScenario,
    CodingSlicedAuditConfig, CodingSlicedAuditError, CodingSlicedAuditResponseRejectionKind,
    CodingSlicedAuditSource, CodingVerifierStatus, SealedRepositoryEnvironment,
    SealedRepositoryFile, SealedRepositoryLimits, build_sliced_audit_manifest,
    qualify_coding_environment,
};
use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, InferenceMode, Locality, MessageId, ModelAdapter,
    ModelIdentity, ModelMessage, ModelRequest, ModelRequestPreflight, ModelResponse, ModelRole,
    ReasoningEffort, SamplingParameters, Sha256Digest, TokenUsage, ToolCallProposal,
    ToolSchemaLimits, ToolSchemaValidator,
};
use serde_json::{Value, json};
use std::io;

const IMPLEMENTATION: &str = r"fn helper(value: i32) -> i32 {
    value * 2
}

fn entry(value: i32) -> i32 {
    helper(value) + 1
}
";

struct ExactVerifier;

impl CandidateVerifier for ExactVerifier {
    type Error = io::Error;

    fn verify(
        &mut self,
        files: &[SealedRepositoryFile],
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, Self::Error> {
        let passed = files
            .iter()
            .find(|file| file.path == "src/lib.rs")
            .is_some_and(|file| file.content == IMPLEMENTATION);
        Ok(CandidateVerification {
            passed,
            summary: if passed {
                "exact source passed"
            } else {
                "exact source differs"
            }
            .to_owned(),
            evidence: json!({"exact_source": passed}),
        })
    }
}

struct AdaptiveSlicedAdapter {
    identity: ModelIdentity,
    phase: u8,
    unknown_span_responses_remaining: u16,
    output_limited_review_responses_remaining: u16,
    overbound_logic_note_responses_remaining: u16,
    audit_fault: Option<AuditFault>,
    requests: Vec<ModelRequest>,
    preflight_requests: Vec<ModelRequest>,
    oversize_direct_audit_preflight: bool,
}

#[derive(Clone, Copy)]
enum AuditFault {
    WrongModelIdentity,
    ToolCall,
}

impl AdaptiveSlicedAdapter {
    fn new() -> Self {
        Self {
            identity: ModelIdentity {
                model: "fixture/sliced-auditor".to_owned(),
                model_revision: "1".to_owned(),
                artifact_sha256: Sha256Digest::hash(b"fixture-sliced-model"),
                quantization: "fixture".to_owned(),
                runtime: "scripted".to_owned(),
                runtime_revision: "1".to_owned(),
                hardware_profile: "test".to_owned(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            phase: 0,
            unknown_span_responses_remaining: 0,
            output_limited_review_responses_remaining: 0,
            overbound_logic_note_responses_remaining: 0,
            audit_fault: None,
            requests: Vec::new(),
            preflight_requests: Vec::new(),
            oversize_direct_audit_preflight: false,
        }
    }

    fn with_unknown_span_responses(mut self, count: u16) -> Self {
        self.unknown_span_responses_remaining = count;
        self
    }

    fn with_output_limited_review_responses(mut self, count: u16) -> Self {
        self.output_limited_review_responses_remaining = count;
        self
    }

    fn with_overbound_logic_note_responses(mut self, count: u16) -> Self {
        self.overbound_logic_note_responses_remaining = count;
        self
    }

    fn with_audit_fault(mut self, fault: AuditFault) -> Self {
        self.audit_fault = Some(fault);
        self
    }

    fn audit_only() -> Self {
        Self {
            phase: 2,
            ..Self::new()
        }
    }

    fn with_oversize_direct_audit_preflight(mut self) -> Self {
        self.oversize_direct_audit_preflight = true;
        self
    }

    fn response(
        &self,
        request: &ModelRequest,
        message: ModelMessage,
        reason: FinishReason,
    ) -> ModelResponse {
        ModelResponse {
            request_id: request.request_id,
            model: self.identity.clone(),
            message,
            usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 40,
            },
            finish_reason: reason,
            incomplete_tool_calls: Vec::new(),
            retained_reasoning_sha256: None,
        }
    }

    fn text_response(&self, request: &ModelRequest, text: String) -> ModelResponse {
        self.response(
            request,
            ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text(text)],
                reasoning_content: None,
                tool_calls: Vec::new(),
            },
            FinishReason::Stop,
        )
    }
}

struct ConfigurableAuditEnvironment {
    candidate: CodingPreCompletionCandidate,
    source: CodingSlicedAuditSource,
    config: CodingSlicedAuditConfig,
    route: CodingContextRoute,
    verifier_runs: u32,
}

impl CodingQualificationEnvironment for ConfigurableAuditEnvironment {
    type Error = io::Error;

    fn tool_definitions(&self) -> &[local_ai_core::ToolDefinition] {
        &[]
    }

    fn execute(
        &mut self,
        _call: &ToolCallProposal,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        Err(io::Error::other("audit-only environment has no tools"))
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        CodingVerifierStatus::Passed
    }

    fn pre_completion_candidate(&self) -> Option<CodingPreCompletionCandidate> {
        Some(self.candidate.clone())
    }

    fn sliced_pre_completion_source(&self) -> Option<CodingSlicedAuditSource> {
        Some(self.source.clone())
    }

    fn sliced_pre_completion_config(&self) -> CodingSlicedAuditConfig {
        self.config
    }

    fn pre_completion_context_route(
        &self,
        _source: &CodingSlicedAuditSource,
    ) -> Option<CodingContextRoute> {
        Some(self.route)
    }

    fn independently_verify_completion(
        &mut self,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<CodingCompletionVerification>, Self::Error> {
        self.verifier_runs = self.verifier_runs.saturating_add(1);
        Ok(Some(CodingCompletionVerification {
            candidate_revision_sha256: self.candidate.candidate_revision_sha256,
            passed: true,
            summary: "unchanged fixture candidate passed".to_owned(),
            evidence: json!({"unchanged": true}),
        }))
    }
}

fn configurable_audit_environment() -> ConfigurableAuditEnvironment {
    let before = "pub fn oversized_unit() -> usize { 0 }\n".to_owned();
    let after = format!(
        "pub fn oversized_unit() -> usize {{\n/*{}*/\n7\n}}\n",
        "x".repeat(26 * 1024)
    );
    let candidate_revision_sha256 = Sha256Digest::hash(after.as_bytes());
    let source = CodingSlicedAuditSource::new(
        candidate_revision_sha256,
        Sha256Digest::hash(before.as_bytes()),
        true,
        vec![CodingAuditSourceFile {
            path: "src/lib.rs".to_owned(),
            prior_path: None,
            before_content: Some(before.clone()),
            after_content: Some(after.clone()),
            before_sha256: Some(Sha256Digest::hash(before.as_bytes())),
            after_sha256: Some(candidate_revision_sha256),
            before_bytes: Some(u64::try_from(before.len()).expect("fixture before length")),
            after_bytes: Some(u64::try_from(after.len()).expect("fixture after length")),
            before_mode: Some(0o100_644),
            after_mode: Some(0o100_644),
            binary: false,
            generated: false,
        }],
    );
    ConfigurableAuditEnvironment {
        candidate: CodingPreCompletionCandidate {
            candidate_revision_sha256,
            artifact_manifest: json!({
                "path": "src/lib.rs",
                "bytes": after.len(),
                "sha256": candidate_revision_sha256,
            }),
            candidate_material: json!({"path": "src/lib.rs", "content": after}),
            unresolved_observations: json!([]),
            deterministic_checks: json!({"fixture": "passed"}),
        },
        source,
        config: CodingSlicedAuditConfig {
            max_slice_source_bytes: 32 * 1024,
            overlap_lines: 8,
            max_slices: 128,
            max_logic_note_bytes: 12 * 1024,
            max_findings: 64,
        },
        route: CodingContextRoute::Sliced,
        verifier_runs: 0,
    }
}

impl ModelAdapter for AdaptiveSlicedAdapter {
    type Error = io::Error;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn preflight(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        self.preflight_requests.push(request.clone());
        let direct_audit = request.messages.iter().any(|message| {
            message.content.iter().any(|part| {
                matches!(
                    part,
                    ContentPart::Text(text)
                        if text.starts_with("FROZEN PRE-COMPLETION CANDIDATE PACKET\n")
                )
            })
        });
        Ok(Some(ModelRequestPreflight {
            input_tokens: if self.oversize_direct_audit_preflight && direct_audit {
                40_000
            } else {
                100
            },
            counter_identity: "fixture:exact-input-tokens".to_owned(),
        }))
    }

    #[allow(clippy::too_many_lines)] // One fixture state machine makes request order auditable.
    fn infer(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.requests.push(request.clone());
        if self.phase == 0 {
            self.phase = 1;
            return Ok(self.response(
                request,
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: None,
                    tool_calls: vec![ToolCallProposal {
                        call_id: MessageId::new(),
                        name: "repository_replace".to_owned(),
                        arguments: json!({"path": "src/lib.rs", "content": IMPLEMENTATION}),
                    }],
                },
                FinishReason::ToolCalls,
            ));
        }
        if self.phase == 1 {
            self.phase = 2;
            return Ok(self.response(
                request,
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: None,
                    tool_calls: vec![ToolCallProposal {
                        call_id: MessageId::new(),
                        name: "repository_test".to_owned(),
                        arguments: json!({}),
                    }],
                },
                FinishReason::ToolCalls,
            ));
        }
        if self.phase == 2 {
            self.phase = 3;
            return Ok(self.text_response(request, "DONE".to_owned()));
        }
        let user = request
            .messages
            .iter()
            .find(|message| message.role == ModelRole::User)
            .and_then(|message| message.content.first())
            .and_then(|part| match part {
                ContentPart::Text(text) => Some(text.as_str()),
                _ => None,
            })
            .ok_or_else(|| io::Error::other("audit user packet missing"))?;
        if let Some(raw) = user.strip_prefix("FROZEN SLICED AUDIT REVIEW PACKET\n") {
            let packet: Value = serde_json::from_str(raw)?;
            if self.output_limited_review_responses_remaining > 0 {
                self.output_limited_review_responses_remaining -= 1;
                return Ok(self.response(
                    request,
                    ModelMessage {
                        role: ModelRole::Assistant,
                        content: vec![ContentPart::Text(
                            r#"{"schema_version":1,"observed_span_labels":["truncated"],"logic_note":"#
                                .to_owned(),
                        )],
                        reasoning_content: None,
                        tool_calls: Vec::new(),
                    },
                    FinishReason::OutputLimit,
                ));
            }
            let slice = &packet["slice"];
            let observed_span = slice["after_span"]["label"]
                .as_str()
                .or_else(|| slice["before_span"]["label"].as_str())
                .ok_or_else(|| io::Error::other("slice span missing"))?;
            let mut response = json!({
                "schema_version": 1,
                "observed_span_labels": [observed_span],
                "logic_note": format!(
                    "reviewed through {}",
                    slice["semantic_symbol_path"].as_str().unwrap_or("unknown")
                ),
                "unresolved_context": [],
                "findings": [],
            });
            if self.unknown_span_responses_remaining > 0 {
                self.unknown_span_responses_remaining -= 1;
                response["observed_span_labels"] = json!(["span-unavailable"]);
            }
            if self.overbound_logic_note_responses_remaining > 0 {
                self.overbound_logic_note_responses_remaining -= 1;
                response["logic_note"] = json!("x".repeat(2_049));
            }
            let mut model_response = self.text_response(request, serde_json::to_string(&response)?);
            if let Some(fault) = self.audit_fault.take() {
                match fault {
                    AuditFault::WrongModelIdentity => {
                        "fixture/wrong-auditor".clone_into(&mut model_response.model.model);
                    }
                    AuditFault::ToolCall => {
                        model_response.finish_reason = FinishReason::ToolCalls;
                        model_response.message.content.clear();
                        model_response.message.tool_calls.push(ToolCallProposal {
                            call_id: MessageId::new(),
                            name: "repository_read".to_owned(),
                            arguments: json!({"path": "src/lib.rs"}),
                        });
                    }
                }
            }
            return Ok(model_response);
        }
        if user.starts_with("FROZEN SLICED AUDIT RECONCILIATION PACKET\n") {
            return Ok(
                self.text_response(request, r#"{"disposition":"no_issue_found"}"#.to_owned())
            );
        }
        Err(io::Error::other("unexpected scripted request"))
    }
}

fn assert_exact_review_schema(request: &ModelRequest) {
    let user = request
        .messages
        .iter()
        .find(|message| message.role == ModelRole::User)
        .and_then(|message| message.content.first())
        .and_then(|part| match part {
            ContentPart::Text(text) => Some(text.as_str()),
            _ => None,
        })
        .expect("audit user packet");
    let Some(raw) = user.strip_prefix("FROZEN SLICED AUDIT REVIEW PACKET\n") else {
        return;
    };
    let packet: Value = serde_json::from_str(raw).expect("review packet JSON");
    let properties = &request
        .output_constraint
        .as_ref()
        .expect("audit output constraint")
        .json_schema["properties"];
    assert_eq!(properties["schema_version"]["const"], json!(1));
    assert!(properties.get("audit_id").is_none());
    assert!(properties.get("candidate_revision_sha256").is_none());
    assert!(properties.get("slice_id").is_none());
    assert!(properties.get("previous_logic_note_sha256").is_none());
    assert_eq!(properties["observed_span_labels"]["maxItems"], json!(16));
    assert_eq!(properties["logic_note"]["maxLength"], json!(2_048));
    assert_eq!(properties["unresolved_context"]["maxItems"], json!(2));
    assert_eq!(properties["findings"]["maxItems"], json!(2));
    assert_eq!(
        properties["unresolved_context"]["items"]["properties"]["symbol_or_path"]["maxLength"],
        json!(256)
    );
    assert_eq!(
        properties["unresolved_context"]["items"]["properties"]["reason"]["maxLength"],
        json!(512)
    );
    assert_eq!(
        properties["findings"]["items"]["properties"]["causal_description"]["maxLength"],
        json!(768)
    );
    assert_eq!(
        properties["findings"]["items"]["properties"]["affected_requirement"]["maxLength"],
        json!(512)
    );
    assert_eq!(
        properties["findings"]["items"]["properties"]["proposed_repair"]["maxLength"],
        json!(768)
    );
    let slice = &packet["slice"];
    let observed_span = slice["after_span"]["label"]
        .as_str()
        .or_else(|| slice["before_span"]["label"].as_str())
        .expect("slice span");
    let valid = json!({
        "schema_version": 1,
        "observed_span_labels": [observed_span],
        "logic_note": "bounded review",
        "unresolved_context": [],
        "findings": []
    });
    let validator = ToolSchemaValidator::compile(
        &request
            .output_constraint
            .as_ref()
            .expect("audit output constraint")
            .json_schema,
        ToolSchemaLimits::default(),
    )
    .expect("exact review schema compiles");
    validator.validate(&valid).expect("semantic labels pass");
    let mut unknown = valid;
    unknown["observed_span_labels"] = json!(["span-unavailable"]);
    assert!(validator.validate(&unknown).is_err());

    let serialized = serde_json::to_string(&packet).expect("packet serializes");
    for forbidden in [
        "audit_id",
        "candidate_revision_sha256",
        "manifest_sha256",
        "slice_id",
        "span_id",
        "previous_logic_note_sha256",
        "artifact_manifest",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "model packet exposed controller identity field {forbidden}"
        );
    }
}

#[test]
fn controller_uses_the_environment_sliced_config_for_the_frozen_manifest() {
    let mut environment = configurable_audit_environment();
    let acceptance = json!({
        "user_request": "Review the exact oversized semantic unit.",
        "required_final_text": "DONE",
    });
    assert!(matches!(
        build_sliced_audit_manifest(
            &environment.source,
            &acceptance,
            &environment.candidate.deterministic_checks,
            &environment.candidate.unresolved_observations,
            CodingSlicedAuditConfig::default(),
        ),
        Err(CodingSlicedAuditError::OversizedUnit(_))
    ));

    let scenario = CodingQualificationScenario {
        name: "environment-sliced-config".to_owned(),
        system_prompt: None,
        user_prompt: "Review the exact oversized semantic unit.".to_owned(),
        expected_final_text: "DONE".to_owned(),
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: Some(1_024),
        sampling: SamplingParameters {
            temperature_milli: 0,
            top_p_milli: 1_000,
        },
        max_model_turns: 8,
        max_tool_calls: 1,
        max_output_tokens_per_turn: 8_192,
        context_budget_tokens: 32_768,
        context_checkpoint_trigger_tokens: None,
    };
    let mut adapter = AdaptiveSlicedAdapter::audit_only();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert_eq!(report.completion_verifications.len(), 1);
    assert_eq!(environment.verifier_runs, 1);
    assert_eq!(
        report.sliced_pre_completion_audits[0]
            .session
            .manifest
            .config_sha256,
        build_sliced_audit_manifest(
            &environment.source,
            &acceptance,
            &environment.candidate.deterministic_checks,
            &environment.candidate.unresolved_observations,
            environment.config,
        )
        .expect("custom manifest")
        .config_sha256
    );
}

#[test]
fn oversized_direct_audit_preflight_falls_back_to_one_sliced_generation() {
    let mut environment = configurable_audit_environment();
    environment.route = CodingContextRoute::Direct;
    let scenario = CodingQualificationScenario {
        name: "direct-audit-context-fallback".to_owned(),
        system_prompt: None,
        user_prompt: "Review the exact candidate, then finish.".to_owned(),
        expected_final_text: "DONE".to_owned(),
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: Some(1_024),
        sampling: SamplingParameters {
            temperature_milli: 0,
            top_p_milli: 1_000,
        },
        max_model_turns: 8,
        max_tool_calls: 1,
        max_output_tokens_per_turn: 8_192,
        context_budget_tokens: 32_768,
        context_checkpoint_trigger_tokens: None,
    };
    let mut adapter = AdaptiveSlicedAdapter::audit_only().with_oversize_direct_audit_preflight();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert_eq!(report.completion_verifications.len(), 1);
    assert_eq!(environment.verifier_runs, 1);
    assert_eq!(
        report.request_preflights[1].disposition,
        local_ai_controller::CodingRequestPreflightDisposition::RejectedContextCapacity
    );
    assert_eq!(
        report.pre_completion_audits[0].packet.context_route,
        Some(CodingContextRoute::Sliced)
    );
    assert!(
        report.pre_completion_audits[0]
            .packet
            .bounded_audit_source
            .is_none()
    );
    assert!(
        report.pre_completion_audits[0]
            .packet
            .sliced_audit_source_sha256
            .is_some()
    );
    assert!(adapter.preflight_requests.iter().any(|request| {
        request.messages.iter().any(|message| {
            message.content.iter().any(|part| {
                matches!(
                    part,
                    ContentPart::Text(text)
                        if text.starts_with("FROZEN PRE-COMPLETION CANDIDATE PACKET\n")
                )
            })
        })
    }));
    assert!(adapter.requests.iter().all(|request| {
        request.messages.iter().all(|message| {
            message.content.iter().all(|part| {
                !matches!(
                    part,
                    ContentPart::Text(text)
                        if text.starts_with("FROZEN PRE-COMPLETION CANDIDATE PACKET\n")
                )
            })
        })
    }));
}

#[test]
fn sealed_code_completion_uses_one_multi_turn_sliced_generation_then_unchanged_verifier() {
    let files = vec![SealedRepositoryFile {
        path: "src/lib.rs".to_owned(),
        content: "fn entry(_value: i32) -> i32 { 0 }\n".to_owned(),
        writable: true,
    }];
    let mut environment =
        SealedRepositoryEnvironment::new(files, SealedRepositoryLimits::default(), ExactVerifier)
            .expect("environment");
    let scenario = CodingQualificationScenario {
        name: "sliced-audit-controller".to_owned(),
        system_prompt: None,
        user_prompt: "Implement helper and entry, test, then finish.".to_owned(),
        expected_final_text: "DONE".to_owned(),
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: Some(1_024),
        sampling: SamplingParameters {
            temperature_milli: 0,
            top_p_milli: 1_000,
        },
        max_model_turns: 16,
        max_tool_calls: 8,
        max_output_tokens_per_turn: 8_192,
        context_budget_tokens: 32_768,
        context_checkpoint_trigger_tokens: None,
    };
    let mut adapter = AdaptiveSlicedAdapter::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert!(matches!(
        report.pre_completion_audits[0].result,
        CodingPreCompletionAuditResult::NoIssueFound {}
    ));
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(report.completion_verifications[0].passed);
    let sliced = &report.sliced_pre_completion_audits[0];
    assert_eq!(sliced.turns.len(), sliced.session.manifest.slices.len() + 1);
    assert_eq!(report.pre_completion_audits[0].request_id, sliced.audit_id);
    assert_eq!(
        report.pre_completion_audits[0]
            .packet
            .sliced_audit_source_sha256,
        Some(sliced.source_sha256)
    );
    let request_ids = sliced
        .turns
        .iter()
        .map(|turn| turn.request_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(request_ids.len(), sliced.turns.len());
    for request in adapter.requests.iter().skip(3) {
        assert!(request.tools.is_empty());
        assert!(
            request.output_constraint.is_some(),
            "every sliced audit turn must carry a typed output constraint"
        );
        let schema = serde_json::to_string(
            &request
                .output_constraint
                .as_ref()
                .expect("checked above")
                .json_schema,
        )
        .expect("audit schema serializes");
        assert!(!schema.contains("uint16"));
        assert_exact_review_schema(request);
        assert_eq!(request.max_reasoning_tokens, Some(1_024));
        let serialized = serde_json::to_string(request).expect("request serializes");
        assert!(!serialized.contains("candidate_material"));
    }
}

fn correction_scenario() -> CodingQualificationScenario {
    CodingQualificationScenario {
        name: "sliced-audit-response-correction".to_owned(),
        system_prompt: None,
        user_prompt: "Implement helper and entry, test, then finish.".to_owned(),
        expected_final_text: "DONE".to_owned(),
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: Some(1_024),
        sampling: SamplingParameters {
            temperature_milli: 0,
            top_p_milli: 1_000,
        },
        max_model_turns: 16,
        max_tool_calls: 8,
        max_output_tokens_per_turn: 8_192,
        context_budget_tokens: 32_768,
        context_checkpoint_trigger_tokens: None,
    }
}

fn correction_environment() -> SealedRepositoryEnvironment<ExactVerifier> {
    SealedRepositoryEnvironment::new(
        vec![SealedRepositoryFile {
            path: "src/lib.rs".to_owned(),
            content: "fn entry(_value: i32) -> i32 { 0 }\n".to_owned(),
            writable: true,
        }],
        SealedRepositoryLimits::default(),
        ExactVerifier,
    )
    .expect("environment")
}

#[test]
fn one_unknown_semantic_span_is_replaced_inside_the_same_audit_generation() {
    let mut environment = correction_environment();
    let scenario = correction_scenario();
    let mut adapter = AdaptiveSlicedAdapter::new().with_unknown_span_responses(1);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert!(report.repair_problems.is_empty());
    let sliced = &report.sliced_pre_completion_audits[0];
    assert_eq!(sliced.rejected_responses.len(), 1);
    let rejected = &sliced.rejected_responses[0];
    assert_eq!(rejected.correction_attempt, 0);
    assert_eq!(rejected.corrections_remaining, None);
    assert_eq!(
        rejected.rejection,
        CodingSlicedAuditResponseRejectionKind::InvalidSpanReference
    );
    assert_eq!(sliced.requests.len(), sliced.turns.len() + 1);
    assert_eq!(sliced.requests[0].turn, sliced.requests[1].turn);
    assert_eq!(
        sliced.requests[0].session_before_sha256,
        sliced.requests[1].session_before_sha256
    );
    assert_eq!(sliced.requests[0].generation_ordinal, 0);
    assert_eq!(sliced.requests[1].generation_ordinal, 1);
    let correction_request = &sliced.requests[1].request;
    let correction_system = correction_request
        .messages
        .iter()
        .find(|message| message.role == ModelRole::System)
        .and_then(|message| message.content.first())
        .and_then(|part| match part {
            ContentPart::Text(text) => Some(text.as_str()),
            _ => None,
        })
        .expect("correction system prompt");
    assert!(correction_system.contains("replacement observation 1"));
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(report.completion_verifications[0].passed);
}

#[test]
fn one_output_limited_review_is_replaced_inside_the_same_audit_generation() {
    let mut environment = correction_environment();
    let scenario = correction_scenario();
    let mut adapter = AdaptiveSlicedAdapter::new().with_output_limited_review_responses(1);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert!(report.pre_completion_audit_replays.is_empty());
    assert!(report.repair_problems.is_empty());
    assert_eq!(report.output_limit_recoveries, 1);
    let sliced = &report.sliced_pre_completion_audits[0];
    assert_eq!(sliced.rejected_responses.len(), 1);
    let rejected = &sliced.rejected_responses[0];
    assert_eq!(rejected.correction_attempt, 0);
    assert_eq!(rejected.corrections_remaining, None);
    assert_eq!(
        rejected.rejection,
        CodingSlicedAuditResponseRejectionKind::OutputLimit
    );
    assert_eq!(sliced.requests.len(), sliced.turns.len() + 1);
    assert_eq!(sliced.requests[0].turn, sliced.requests[1].turn);
    assert_eq!(
        sliced.requests[0].session_before_sha256,
        sliced.requests[1].session_before_sha256
    );
    assert_eq!(sliced.requests[0].generation_ordinal, 0);
    assert_eq!(sliced.requests[1].generation_ordinal, 1);
    let correction_request = &sliced.requests[1].request;
    let correction_system = correction_request
        .messages
        .iter()
        .find(|message| message.role == ModelRole::System)
        .and_then(|message| message.content.first())
        .and_then(|part| match part {
            ContentPart::Text(text) => Some(text.as_str()),
            _ => None,
        })
        .expect("correction system prompt");
    assert!(correction_system.contains("prior response was truncated"));
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(report.completion_verifications[0].passed);
}

#[test]
fn one_overbound_review_is_replaced_even_when_the_adapter_ignores_the_schema() {
    let mut environment = correction_environment();
    let scenario = correction_scenario();
    let mut adapter = AdaptiveSlicedAdapter::new().with_overbound_logic_note_responses(1);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert!(report.pre_completion_audit_replays.is_empty());
    assert!(report.repair_problems.is_empty());
    let sliced = &report.sliced_pre_completion_audits[0];
    assert_eq!(sliced.rejected_responses.len(), 1);
    assert_eq!(
        sliced.rejected_responses[0].rejection,
        CodingSlicedAuditResponseRejectionKind::ReviewBounds
    );
    assert_eq!(sliced.requests.len(), sliced.turns.len() + 1);
    assert_eq!(sliced.requests[0].turn, sliced.requests[1].turn);
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(report.completion_verifications[0].passed);
}

#[test]
fn fourth_invalid_review_response_is_replaced_inside_the_same_generation() {
    let mut environment = correction_environment();
    let scenario = correction_scenario();
    let mut adapter = AdaptiveSlicedAdapter::new().with_unknown_span_responses(4);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert!(report.pre_completion_audit_replays.is_empty());
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(report.completion_verifications[0].passed);
    assert!(report.repair_problems.is_empty());
    let sliced = &report.sliced_pre_completion_audits[0];
    assert!(sliced.requests.len() >= 5);
    assert!(!sliced.turns.is_empty());
    assert_eq!(
        sliced
            .rejected_responses
            .iter()
            .map(|rejected| rejected.correction_attempt)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    assert_eq!(
        sliced
            .rejected_responses
            .iter()
            .map(|rejected| rejected.corrections_remaining)
            .collect::<Vec<_>>(),
        [None, None, None, None]
    );
}

#[test]
fn sliced_audit_model_identity_mismatch_remains_terminal_without_soft_correction() {
    let mut environment = correction_environment();
    let scenario = correction_scenario();
    let mut adapter = AdaptiveSlicedAdapter::new().with_audit_fault(AuditFault::WrongModelIdentity);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::ResponseModelMismatch)
    ));
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    let sliced = &report.sliced_pre_completion_audits[0];
    assert_eq!(sliced.requests.len(), 1);
    assert!(sliced.turns.is_empty());
    assert!(sliced.rejected_responses.is_empty());
    assert!(report.pre_completion_audits.is_empty());
    assert!(report.completion_verifications.is_empty());
}

#[test]
fn sliced_audit_tool_attempt_remains_terminal_without_soft_correction() {
    let mut environment = correction_environment();
    let scenario = correction_scenario();
    let mut adapter = AdaptiveSlicedAdapter::new().with_audit_fault(AuditFault::ToolCall);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::InvalidPreCompletionAuditResponse { .. })
    ));
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    let sliced = &report.sliced_pre_completion_audits[0];
    assert_eq!(sliced.requests.len(), 1);
    assert!(sliced.turns.is_empty());
    assert!(sliced.rejected_responses.is_empty());
    assert!(report.pre_completion_audits.is_empty());
    assert!(report.completion_verifications.is_empty());
}
