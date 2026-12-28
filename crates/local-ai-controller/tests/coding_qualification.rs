use local_ai_controller::{
    CodingCompletionVerification, CodingEpisodeDisposition, CodingHandoffNote,
    CodingHandoffNoteDisposition, CodingPreCompletionAuditResult, CodingPreCompletionCandidate,
    CodingQualificationBoundary, CodingQualificationBoundaryKind, CodingQualificationEnvironment,
    CodingQualificationFailure, CodingQualificationObserver, CodingQualificationScenario,
    CodingRecoveredPreCompletionAudit, CodingRepairProblemObservation, CodingStepDisplayStatus,
    CodingToolConcurrency, CodingVerifierStatus, classify_coding_episode,
    qualify_coding_environment, qualify_coding_environment_with_observer,
};
use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, IncompleteToolCall, InferenceMode, Locality,
    MessageId, ModelAdapter, ModelIdentity, ModelMessage, ModelRequest, ModelRequestPreflight,
    ModelResponse, ModelRole, ReasoningEffort, SamplingParameters, Sha256Digest, TokenUsage,
    ToolCallConstraint, ToolCallProposal, ToolDefinition, ToolSchemaLimits, ToolSchemaValidator,
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io;

enum ScriptedTurn {
    Tool {
        call_id: MessageId,
        name: &'static str,
        arguments: Value,
    },
    ParallelReads,
    ParallelMixed,
    IncompleteDraft {
        call_id: MessageId,
        arguments: String,
    },
    IncompleteMetadata {
        finish_reason: FinishReason,
        fragments: Vec<IncompleteToolCall>,
    },
    Final(&'static str),
    Finish(FinishReason),
    Fail,
}

const TOOL_LOAD: &str = "tool.load";
const TOOL_LATE: &str = "late.tool";

struct ScriptedAdapter {
    identity: ModelIdentity,
    turns: VecDeque<ScriptedTurn>,
    requests: Vec<ModelRequest>,
    preflight_requests: Vec<ModelRequest>,
    preflight_tokens: VecDeque<u64>,
    input_tokens: u64,
}

impl ScriptedAdapter {
    fn new(turns: impl IntoIterator<Item = ScriptedTurn>) -> Self {
        Self {
            identity: ModelIdentity {
                model: "fixture/coding".to_owned(),
                model_revision: "1".to_owned(),
                artifact_sha256: Sha256Digest::hash(b"fixture-model"),
                quantization: "fixture".to_owned(),
                runtime: "scripted".to_owned(),
                runtime_revision: "1".to_owned(),
                hardware_profile: "test".to_owned(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            turns: turns.into_iter().collect(),
            requests: Vec::new(),
            preflight_requests: Vec::new(),
            preflight_tokens: VecDeque::new(),
            input_tokens: 100,
        }
    }

    fn with_input_tokens(mut self, input_tokens: u64) -> Self {
        self.input_tokens = input_tokens;
        self
    }

    fn with_preflight_tokens(mut self, tokens: impl IntoIterator<Item = u64>) -> Self {
        self.preflight_tokens = tokens.into_iter().collect();
        self
    }
}

impl ModelAdapter for ScriptedAdapter {
    type Error = io::Error;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn preflight(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        let Some(input_tokens) = self.preflight_tokens.pop_front() else {
            return Ok(None);
        };
        self.preflight_requests.push(request.clone());
        Ok(Some(ModelRequestPreflight {
            input_tokens,
            counter_identity: "fixture:exact-rendered-request".to_owned(),
        }))
    }

    #[allow(clippy::too_many_lines)] // Keep exact scripted request, recovery, and call linkage in one adapter fixture.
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
        if matches!(turn, ScriptedTurn::Fail) {
            return Err(io::Error::other("scripted adapter failure"));
        }
        let mut incomplete_tool_calls = Vec::new();
        let (message, finish_reason) = match turn {
            ScriptedTurn::Tool {
                call_id,
                name,
                arguments,
            } => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: Some("scripted coding reasoning".to_owned()),
                    tool_calls: vec![ToolCallProposal {
                        call_id,
                        name: name.to_owned(),
                        arguments,
                    }],
                },
                FinishReason::ToolCalls,
            ),
            ScriptedTurn::ParallelReads => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: None,
                    tool_calls: ["first", "second"]
                        .into_iter()
                        .map(|_| ToolCallProposal {
                            call_id: MessageId::new(),
                            name: "repository_read".to_owned(),
                            arguments: json!({"path": "src/value.c"}),
                        })
                        .collect(),
                },
                FinishReason::ToolCalls,
            ),
            ScriptedTurn::ParallelMixed => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: None,
                    tool_calls: ["repository_read", "repository_test"]
                        .into_iter()
                        .map(|name| ToolCallProposal {
                            call_id: MessageId::new(),
                            name: name.to_owned(),
                            arguments: if name == "repository_read" {
                                json!({"path": "src/value.c"})
                            } else {
                                json!({})
                            },
                        })
                        .collect(),
                },
                FinishReason::ToolCalls,
            ),
            ScriptedTurn::IncompleteDraft { call_id, arguments } => {
                incomplete_tool_calls.push(IncompleteToolCall {
                    call_id,
                    name: "draft.append".to_owned(),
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
            ScriptedTurn::IncompleteMetadata {
                finish_reason,
                fragments,
            } => {
                incomplete_tool_calls = fragments;
                (
                    ModelMessage {
                        role: ModelRole::Assistant,
                        content: Vec::new(),
                        reasoning_content: None,
                        tool_calls: Vec::new(),
                    },
                    finish_reason,
                )
            }
            ScriptedTurn::Final(text) => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: vec![ContentPart::Text(text.to_owned())],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                FinishReason::Stop,
            ),
            ScriptedTurn::Finish(reason) => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                reason,
            ),
            ScriptedTurn::Fail => unreachable!("handled before response construction"),
        };
        Ok(ModelResponse {
            request_id: request.request_id,
            model: self.identity.clone(),
            message,
            usage: TokenUsage {
                input_tokens: self.input_tokens,
                output_tokens: 20,
            },
            finish_reason,
            incomplete_tool_calls,
            retained_reasoning_sha256: None,
        })
    }
}

#[allow(clippy::struct_excessive_bools)] // Independent fault toggles keep test cases explicit.
struct FixtureEnvironment {
    definitions: Vec<ToolDefinition>,
    candidate: String,
    status: CodingVerifierStatus,
    calls: usize,
    checkpoint_revision: usize,
    checkpoint_tracks_all_calls: bool,
    handoff_note: Option<CodingHandoffNote>,
    progress_behavior: ProgressBehavior,
    result_behavior: ResultBehavior,
    recoverable_failures_remaining: usize,
    invalid_recoverable_projection: bool,
    constraint: Option<ToolCallConstraint>,
    non_progress_signature: Option<Value>,
    repair_problem_enabled: bool,
    repair_problem_override: Option<CodingRepairProblemObservation>,
    verification_attempts: u64,
    pre_completion_audit_enabled: bool,
    completion_verifier_failures_remaining: usize,
    mutate_unresolved_during_completion_verifier: bool,
    unresolved_observation_revision: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ProgressBehavior {
    Disabled,
    Normal,
    Oversized,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ResultBehavior {
    Normal,
    LargeDiagnostic,
    InfrastructureFailure,
    Oversized,
    Unrecoverable,
}

struct DynamicToolEnvironment {
    definitions: Vec<ToolDefinition>,
    late_loaded: bool,
    status: CodingVerifierStatus,
}

impl DynamicToolEnvironment {
    fn new() -> Self {
        Self {
            definitions: vec![tool(
                TOOL_LOAD,
                "Load one exact deferred tool definition",
                json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {"name": {"const": TOOL_LATE}},
                    "required": ["name"],
                    "additionalProperties": false
                }),
            )],
            late_loaded: false,
            status: CodingVerifierStatus::NotRun,
        }
    }
}

impl CodingQualificationEnvironment for DynamicToolEnvironment {
    type Error = io::Error;

    fn tool_definitions(&self) -> &[ToolDefinition] {
        &self.definitions
    }

    fn execute(
        &mut self,
        call: &ToolCallProposal,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        match call.name.as_str() {
            TOOL_LOAD => {
                self.definitions.push(tool(
                    TOOL_LATE,
                    "Run the deferred verifier",
                    json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }),
                ));
                self.late_loaded = true;
                Ok(json!({"loaded": TOOL_LATE}))
            }
            TOOL_LATE if self.late_loaded => {
                self.status = CodingVerifierStatus::Passed;
                Ok(json!({"passed": true}))
            }
            _ => Err(io::Error::other("unknown dynamic tool call")),
        }
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.status
    }
}

impl FixtureEnvironment {
    fn new() -> Self {
        Self {
            definitions: vec![
                tool(
                    "repository_read",
                    "Read the admitted source file",
                    json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {"path": {"const": "src/value.c"}},
                        "required": ["path"],
                        "additionalProperties": false
                    }),
                ),
                tool(
                    "repository_replace",
                    "Replace the admitted candidate source file",
                    json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {
                            "path": {"const": "src/value.c"},
                            "content": {"type": "string", "maxLength": 128}
                        },
                        "required": ["path", "content"],
                        "additionalProperties": false
                    }),
                ),
                tool(
                    "repository_test",
                    "Run the fixed deterministic verifier",
                    json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }),
                ),
            ],
            candidate: "int value(void) { return 0; }".to_owned(),
            status: CodingVerifierStatus::NotRun,
            calls: 0,
            checkpoint_revision: 0,
            checkpoint_tracks_all_calls: true,
            handoff_note: None,
            progress_behavior: ProgressBehavior::Disabled,
            result_behavior: ResultBehavior::Normal,
            recoverable_failures_remaining: 0,
            invalid_recoverable_projection: false,
            constraint: None,
            non_progress_signature: None,
            repair_problem_enabled: false,
            repair_problem_override: None,
            verification_attempts: 0,
            pre_completion_audit_enabled: false,
            completion_verifier_failures_remaining: 0,
            mutate_unresolved_during_completion_verifier: false,
            unresolved_observation_revision: 0,
        }
    }
}

impl CodingQualificationEnvironment for FixtureEnvironment {
    type Error = io::Error;

    fn tool_definitions(&self) -> &[ToolDefinition] {
        &self.definitions
    }

    fn tool_concurrency(&self, call: &ToolCallProposal) -> CodingToolConcurrency {
        if call.name == "repository_read" {
            CodingToolConcurrency::ParallelReadOnly
        } else {
            CodingToolConcurrency::Exclusive
        }
    }

    fn execute(
        &mut self,
        call: &ToolCallProposal,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        self.calls += 1;
        self.constraint = None;
        if self.checkpoint_tracks_all_calls || call.name != "repository_read" {
            self.checkpoint_revision += 1;
        }
        if self.result_behavior == ResultBehavior::InfrastructureFailure {
            return Err(io::Error::other("fixture infrastructure failure"));
        }
        if self.recoverable_failures_remaining > 0 {
            self.recoverable_failures_remaining -= 1;
            return Err(io::Error::other("fixture model-correctable call error"));
        }
        if self.result_behavior == ResultBehavior::Oversized {
            return Ok(Value::String("x".repeat(1024 * 1024 + 1)));
        }
        if self.result_behavior == ResultBehavior::LargeDiagnostic {
            return Ok(Value::String(format!(
                "HEAD_DIAGNOSTIC_SENTINEL{}TAIL_DIAGNOSTIC_SENTINEL",
                "x".repeat(64 * 1024)
            )));
        }
        if self.result_behavior == ResultBehavior::Unrecoverable {
            self.status = CodingVerifierStatus::Failed;
            return Ok(json!({
                "status": "failed",
                "error_code": "fixture_unrecoverable",
                "recoverable": false,
                "evidence": "retained"
            }));
        }
        match call.name.as_str() {
            "repository_read" => Ok(json!({
                "path": "src/value.c",
                "content": self.candidate,
            })),
            "repository_replace" => {
                call.arguments["content"]
                    .as_str()
                    .ok_or_else(|| io::Error::other("content missing after validation"))?
                    .clone_into(&mut self.candidate);
                self.status = CodingVerifierStatus::NotRun;
                Ok(json!({"replaced": true}))
            }
            "repository_test" => {
                self.verification_attempts = self.verification_attempts.saturating_add(1);
                self.status = if self.candidate.contains("return 37;") {
                    CodingVerifierStatus::Passed
                } else {
                    CodingVerifierStatus::Failed
                };
                Ok(json!({
                    "passed": self.status == CodingVerifierStatus::Passed,
                    "output": if self.status == CodingVerifierStatus::Passed {
                        "all tests passed"
                    } else {
                        "expected 37"
                    }
                }))
            }
            _ => Err(io::Error::other("unknown call reached environment")),
        }
    }

    fn recoverable_execution_failure(
        &self,
        call: &ToolCallProposal,
        error: &Self::Error,
    ) -> Option<Value> {
        (error.to_string() == "fixture model-correctable call error").then(|| {
            if self.invalid_recoverable_projection {
                return json!({
                    "status": "succeeded",
                    "error_code": "fixture_model_correctable",
                    "recoverable": true,
                });
            }
            json!({
                "status": "failed",
                "error_code": "fixture_model_correctable",
                "recoverable": true,
                "tool": call.name,
                "detail": "change the proposal before retrying; no fixture state changed",
            })
        })
    }

    fn recoverable_tool_problem_observation(
        &self,
        call: &ToolCallProposal,
        result: &Value,
    ) -> Option<CodingRepairProblemObservation> {
        (result.get("error_code").and_then(Value::as_str) == Some("fixture_model_correctable"))
            .then(|| CodingRepairProblemObservation {
                lineage: json!({
                    "kind": "fixture_recoverable_tool_problem_v1",
                    "tool": call.name,
                    "target_path": call.arguments.get("path"),
                    "candidate_sha256": Sha256Digest::hash(self.candidate.as_bytes()),
                }),
                observation: json!({
                    "kind": "fixture_no_effect_tool_failure_v1",
                }),
            })
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.status
    }

    fn pre_completion_candidate(&self) -> Option<CodingPreCompletionCandidate> {
        (self.pre_completion_audit_enabled && self.status == CodingVerifierStatus::Passed).then(
            || CodingPreCompletionCandidate {
                candidate_revision_sha256: Sha256Digest::hash(self.candidate.as_bytes()),
                artifact_manifest: json!([{
                    "path": "src/value.c",
                    "bytes": self.candidate.len(),
                    "file_sha256": Sha256Digest::hash(self.candidate.as_bytes()),
                    "writable": true,
                }]),
                candidate_material: json!([{
                    "path": "src/value.c",
                    "content": self.candidate,
                    "writable": true,
                }]),
                unresolved_observations: if self.unresolved_observation_revision == 0 {
                    json!([])
                } else {
                    json!([{
                        "kind": "injected_unresolved_observation",
                        "revision": self.unresolved_observation_revision,
                    }])
                },
                deterministic_checks: json!({
                    "verifier_status": self.status,
                    "verification_attempts": self.verification_attempts,
                }),
            },
        )
    }

    fn independently_verify_completion(
        &mut self,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<CodingCompletionVerification>, Self::Error> {
        if !self.pre_completion_audit_enabled {
            return Ok(None);
        }
        self.verification_attempts = self.verification_attempts.saturating_add(1);
        if self.mutate_unresolved_during_completion_verifier {
            self.unresolved_observation_revision =
                self.unresolved_observation_revision.saturating_add(1);
        }
        let forced_failure = self.completion_verifier_failures_remaining > 0;
        self.completion_verifier_failures_remaining = self
            .completion_verifier_failures_remaining
            .saturating_sub(1);
        let passed = self.candidate.contains("return 37;") && !forced_failure;
        self.status = if passed {
            CodingVerifierStatus::Passed
        } else {
            CodingVerifierStatus::Failed
        };
        Ok(Some(CodingCompletionVerification {
            candidate_revision_sha256: Sha256Digest::hash(self.candidate.as_bytes()),
            passed,
            summary: if passed {
                "independent completion verifier passed"
            } else {
                "independent completion verifier rejected the candidate"
            }
            .to_owned(),
            evidence: json!({
                "forced_failure": forced_failure,
                "verification_attempt": self.verification_attempts,
            }),
        }))
    }

    fn model_context_checkpoint(&self) -> Option<Value> {
        Some(json!({
            "kind": "fixture_checkpoint_v1",
            "candidate": self.candidate,
            "verifier_status": self.status,
            "settled_call_count": self.checkpoint_revision,
        }))
    }

    fn model_handoff_note(&self) -> Option<CodingHandoffNote> {
        self.handoff_note.clone()
    }

    fn qualification_evidence_snapshot(&self) -> Option<Value> {
        Some(json!({
            "kind": "fixture_qualification_evidence_v1",
            "candidate": self.candidate,
            "candidate_sha256": Sha256Digest::hash(self.candidate.as_bytes()),
            "verifier_status": self.status,
        }))
    }

    fn model_progress_update(&self) -> Option<Value> {
        match self.progress_behavior {
            ProgressBehavior::Disabled => return None,
            ProgressBehavior::Oversized => {
                return Some(json!({"oversized": "x".repeat(64 * 1024)}));
            }
            ProgressBehavior::Normal => {}
        }
        let (next_required_tool, next_required_outcome) = if !self.candidate.contains("return 37;")
        {
            (
                "repository_replace",
                "replace the candidate with the required implementation",
            )
        } else if self.status != CodingVerifierStatus::Passed {
            ("repository_test", "run the independent verifier")
        } else {
            ("none", "reply with the required final text")
        };
        Some(json!({
            "next_required_tool": next_required_tool,
            "next_required_outcome": next_required_outcome,
            "candidate_sha256": Sha256Digest::hash(self.candidate.as_bytes()),
            "verifier_status": self.status,
        }))
    }

    fn model_tool_call_constraint(&self) -> Option<ToolCallConstraint> {
        self.constraint.clone()
    }

    fn non_progress_signature(&self) -> Option<Value> {
        self.non_progress_signature.clone()
    }

    fn repair_problem_observation(&self) -> Option<CodingRepairProblemObservation> {
        if let Some(problem) = &self.repair_problem_override {
            return Some(problem.clone());
        }
        (self.repair_problem_enabled && self.status == CodingVerifierStatus::Failed).then(|| {
            CodingRepairProblemObservation {
                lineage: json!({"kind": "fixture_candidate_correctness_v1"}),
                observation: json!({
                    "kind": "fixture_verification_failure_v1",
                    "verification_sequence": self.verification_attempts,
                    "candidate_sha256": Sha256Digest::hash(self.candidate.as_bytes()),
                }),
            }
        })
    }
}

fn tool(name: &str, description: &str, input_schema: Value) -> ToolDefinition {
    ToolDefinition {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema,
    }
}

fn scenario() -> CodingQualificationScenario {
    CodingQualificationScenario {
        name: "sealed-coding-fixture".to_owned(),
        system_prompt: Some("Inspect, repair, and verify the sealed repository.".to_owned()),
        user_prompt: "Make value() return 37, run the verifier, then reply DONE.".to_owned(),
        expected_final_text: "DONE".to_owned(),
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: None,
        sampling: SamplingParameters::greedy(),
        max_model_turns: 10,
        max_tool_calls: 8,
        max_output_tokens_per_turn: 512,
        context_budget_tokens: 8_192,
        context_checkpoint_trigger_tokens: None,
    }
}

fn call(name: &'static str, arguments: Value) -> ScriptedTurn {
    ScriptedTurn::Tool {
        call_id: MessageId::new(),
        name,
        arguments,
    }
}

#[derive(Default)]
struct RecordingObserver {
    boundaries: Vec<(u64, CodingQualificationBoundaryKind, usize, Option<Value>)>,
    fail_once_at: Option<CodingQualificationBoundaryKind>,
}

impl CodingQualificationObserver for RecordingObserver {
    fn observe(&mut self, boundary: CodingQualificationBoundary<'_>) -> Result<(), String> {
        self.boundaries.push((
            boundary.sequence,
            boundary.kind,
            boundary.report.transcript.len(),
            boundary.environment_snapshot.cloned(),
        ));
        if self.fail_once_at == Some(boundary.kind) {
            self.fail_once_at = None;
            return Err("fixture evidence sink unavailable".to_owned());
        }
        Ok(())
    }
}

#[derive(Default)]
struct RecoveredAuditObserver {
    recoveries: usize,
    boundaries: Vec<CodingQualificationBoundaryKind>,
    corrupt_result_digest: bool,
}

impl CodingQualificationObserver for RecoveredAuditObserver {
    fn recover_pre_completion_audit(
        &mut self,
        packet: &local_ai_controller::CodingPreCompletionAuditPacket,
        packet_sha256: Sha256Digest,
    ) -> Result<Option<CodingRecoveredPreCompletionAudit>, String> {
        self.recoveries += 1;
        let result = CodingPreCompletionAuditResult::NoIssueFound {};
        let mut result_sha256 =
            Sha256Digest::hash(&serde_json::to_vec(&result).expect("serialize recovered audit"));
        if self.corrupt_result_digest {
            result_sha256 = Sha256Digest::hash(b"wrong recovered audit result");
        }
        Ok(Some(CodingRecoveredPreCompletionAudit {
            request_id: MessageId::new(),
            request_sha256: Sha256Digest::hash(b"durable prior audit request"),
            packet_sha256,
            result_sha256,
            packet: packet.clone(),
            result,
        }))
    }

    fn observe(&mut self, boundary: CodingQualificationBoundary<'_>) -> Result<(), String> {
        self.boundaries.push(boundary.kind);
        Ok(())
    }
}

#[test]
fn dynamic_read_replace_test_and_completion_passes() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let mut bounded = scenario();
    bounded.max_reasoning_tokens_per_turn = Some(64);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &bounded, &mut || false);

    assert!(report.passed());
    assert_eq!(report.model_turns, 4);
    assert_eq!(report.tool_calls, 3);
    assert_eq!(report.verifier_status, CodingVerifierStatus::Passed);
    assert_eq!(environment.calls, 3);
    assert_eq!(adapter.requests.len(), 4);
    assert!(
        adapter
            .requests
            .iter()
            .all(|request| request.max_reasoning_tokens == Some(64))
    );
    assert!(
        adapter
            .requests
            .windows(2)
            .all(|pair| pair[0].session_id == pair[1].session_id)
    );
    assert_eq!(report.transcript.len(), 9);
    let trajectory = report
        .trajectory
        .as_ref()
        .expect("normalized trajectory is always emitted");
    assert_eq!(trajectory.model_turns, 4);
    assert_eq!(trajectory.controller_tool_calls, 3);
    assert_eq!(trajectory.actions.proposed, 3);
    assert_eq!(trajectory.actions.settled_succeeded, 3);
    assert_eq!(trajectory.input_tokens, 400);
    assert_eq!(trajectory.output_tokens, 80);
    trajectory.verify_integrity().expect("trajectory integrity");
    let mut forged_trajectory = trajectory.clone();
    forged_trajectory.model_turns = 99;
    assert!(forged_trajectory.verify_integrity().is_err());
}

#[test]
fn exact_candidate_receives_one_audit_and_unchanged_independent_verifier_rerun() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(r#"{"disposition":"no_issue_found"}"#),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.pre_completion_audit_enabled = true;

    let mut audit_scenario = scenario();
    audit_scenario.max_audit_reasoning_tokens_per_turn = Some(64);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &audit_scenario, &mut || {
            false
        });

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.model_turns, 4);
    assert_eq!(report.tool_calls, 2);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert!(matches!(
        report.pre_completion_audits[0].result,
        CodingPreCompletionAuditResult::NoIssueFound {}
    ));
    assert!(report.pre_completion_audit_replays.is_empty());
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(report.completion_verifications[0].passed);
    assert_eq!(environment.verification_attempts, 2);
    assert!(adapter.requests[3].tools.is_empty());
    assert!(
        adapter.requests[..3]
            .iter()
            .all(|request| request.max_reasoning_tokens.is_none())
    );
    assert_eq!(adapter.requests[3].max_reasoning_tokens, Some(64));
    let audit_constraint = adapter.requests[3]
        .output_constraint
        .as_ref()
        .expect("audit request must carry a typed output constraint");
    let audit_validator =
        ToolSchemaValidator::compile(&audit_constraint.json_schema, ToolSchemaLimits::default())
            .expect("audit response schema compiles");
    let repair_variant = audit_constraint.json_schema["oneOf"]
        .as_array()
        .expect("audit schema variants")
        .iter()
        .find(|variant| variant["properties"]["disposition"]["const"] == "repair_required")
        .expect("repair-required audit variant");
    assert_eq!(repair_variant["properties"]["evidence"]["type"], "object");
    assert_eq!(repair_variant["properties"]["evidence"]["minProperties"], 1);
    audit_validator
        .validate(&json!({"disposition":"no_issue_found"}))
        .expect("typed no-issue result satisfies the generation schema");
    audit_validator
        .validate(&json!({
            "disposition":"repair_required",
            "affected_requirement":"checked addition",
            "evidence":{"line":1},
            "proposed_repair":"use checked_add"
        }))
        .expect("typed repair result with object evidence");
    assert!(
        audit_validator
            .validate(&json!({
                "disposition":"repair_required",
                "affected_requirement":"checked addition",
                "evidence":"not an object",
                "proposed_repair":"use checked_add"
            }))
            .is_err()
    );
    assert!(
        audit_validator
            .validate(&json!({
                "disposition":"repair_required",
                "affected_requirement":"checked addition",
                "evidence":{},
                "proposed_repair":"use checked_add"
            }))
            .is_err()
    );
    assert!(
        audit_validator
            .validate(&json!({"disposition":"no_issue_found","unsupported":true}))
            .is_err(),
        "the generation schema must reject fields the controller parser rejects"
    );
    assert!(adapter.requests[3].messages.iter().any(|message| {
        matches!(
            message.content.as_slice(),
            [ContentPart::Text(text)] if text.contains("FROZEN PRE-COMPLETION CANDIDATE PACKET")
        )
    }));
    let trajectory = report.trajectory.as_ref().expect("trajectory");
    assert_eq!(trajectory.schema_version, 4);
    assert_eq!(trajectory.pre_completion_audits, 1);
    assert_eq!(trajectory.pre_completion_audit_replays, 0);
    assert_eq!(trajectory.completion_verifier_reruns, 1);
}

#[test]
fn durable_recovered_audit_replays_without_a_second_model_generation() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.pre_completion_audit_enabled = true;
    let mut observer = RecoveredAuditObserver::default();

    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(observer.recoveries, 1);
    assert_eq!(report.model_turns, 3);
    assert_eq!(adapter.requests.len(), 3);
    assert!(report.pre_completion_audit_requests.is_empty());
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audit_replays.len(), 1);
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(
        observer
            .boundaries
            .contains(&CodingQualificationBoundaryKind::PreCompletionAuditSettled)
    );
}

#[test]
fn corrupt_durable_recovered_audit_stops_fail_closed() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.pre_completion_audit_enabled = true;
    let mut observer = RecoveredAuditObserver {
        corrupt_result_digest: true,
        ..RecoveredAuditObserver::default()
    };

    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );

    assert!(!report.passed());
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::PreCompletionCandidateChanged)
    ));
    assert_eq!(adapter.requests.len(), 3);
    assert!(report.pre_completion_audits.is_empty());
}

#[test]
fn audit_finding_enters_existing_repair_lineage_and_new_revision_is_reaudited() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(
            r#"{"disposition":"repair_required","affected_requirement":"source must retain an audit marker","evidence":{"path":"src/value.c","missing":"audit marker"},"proposed_repair":"add the required marker without changing behavior"}"#,
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "/* audited */ int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(r#"{"disposition":"no_issue_found"}"#),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.pre_completion_audit_enabled = true;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audits.len(), 2);
    assert_ne!(
        report.pre_completion_audits[0]
            .packet
            .candidate
            .candidate_revision_sha256,
        report.pre_completion_audits[1]
            .packet
            .candidate
            .candidate_revision_sha256
    );
    assert_eq!(report.repair_problems.len(), 1);
    assert_eq!(report.repair_problems[0].repair_attempt, 0);
    assert_eq!(
        report.repair_problems[0].lineage["kind"],
        "pre_completion_audit_repair_v1"
    );
    let repair_request =
        serde_json::to_string(&adapter.requests[4]).expect("serialize audit repair request");
    assert!(repair_request.contains("no fixed retry cap"));
    assert!(!repair_request.contains("three-attempt causal repair budget"));
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(report.completion_verifications[0].passed);
}

#[test]
fn unchanged_candidate_reuses_repair_audit_without_another_generation() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(
            r#"{"disposition":"repair_required","affected_requirement":"missing audit marker","evidence":{"path":"src/value.c"},"proposed_repair":"add the marker"}"#,
        ),
        ScriptedTurn::Final("DONE"),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "/* audited */ int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(r#"{"disposition":"no_issue_found"}"#),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.pre_completion_audit_enabled = true;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audits.len(), 2);
    assert_eq!(report.pre_completion_audit_replays.len(), 1);
    assert_eq!(report.repair_problems.len(), 1);
    assert_eq!(adapter.requests.len(), 9);
}

#[test]
fn audit_no_issue_cannot_override_a_failed_independent_verifier() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(r#"{"disposition":"no_issue_found"}"#),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.pre_completion_audit_enabled = true;
    environment.completion_verifier_failures_remaining = 1;
    environment.repair_problem_enabled = true;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audit_replays.len(), 1);
    assert_eq!(report.completion_verifications.len(), 2);
    assert!(!report.completion_verifications[0].passed);
    assert!(report.completion_verifications[1].passed);
    assert_eq!(report.repair_problems.len(), 1);
    assert_eq!(report.repair_problems[0].repair_attempt, 0);
}

#[test]
fn independent_verifier_cannot_change_frozen_unresolved_observations() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(r#"{"disposition":"no_issue_found"}"#),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.pre_completion_audit_enabled = true;
    environment.mutate_unresolved_during_completion_verifier = true;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(!report.passed());
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::PreCompletionCandidateChanged)
    ));
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert_eq!(report.completion_verifications.len(), 1);
    assert!(report.completion_verifications[0].passed);
}

#[test]
fn malformed_or_abort_audit_responses_stop_fail_closed() {
    let scripts = [
        ("not-json", "invalid_pre_completion_audit_response"),
        (
            r#"{"disposition":"no_issue_found","unsupported_claim":"ignored"}"#,
            "invalid_pre_completion_audit_response",
        ),
        (
            r#"{"disposition":"abort","reason":"candidate cannot be supported safely"}"#,
            "pre_completion_audit_aborted",
        ),
    ];
    for (audit_response, expected_failure_kind) in scripts {
        let mut adapter = ScriptedAdapter::new([
            call(
                "repository_replace",
                json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
            ),
            call("repository_test", json!({})),
            ScriptedTurn::Final("DONE"),
            ScriptedTurn::Final(audit_response),
        ]);
        let mut environment = FixtureEnvironment::new();
        environment.pre_completion_audit_enabled = true;

        let report =
            qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

        assert!(!report.passed());
        assert_eq!(
            report.trajectory.as_ref().unwrap().failure_kind.as_deref(),
            Some(expected_failure_kind)
        );
    }
}

#[test]
fn settled_boundary_observer_retains_candidate_after_each_linked_tool_result() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let mut observer = RecordingObserver::default();

    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(
        observer
            .boundaries
            .iter()
            .map(|(_, kind, _, _)| *kind)
            .collect::<Vec<_>>(),
        vec![
            CodingQualificationBoundaryKind::InitialState,
            CodingQualificationBoundaryKind::ModelResponseAccepted,
            CodingQualificationBoundaryKind::ToolResultSettled,
            CodingQualificationBoundaryKind::ModelResponseAccepted,
            CodingQualificationBoundaryKind::ToolResultSettled,
            CodingQualificationBoundaryKind::ModelResponseAccepted,
            CodingQualificationBoundaryKind::Terminal,
        ]
    );
    assert!(
        observer
            .boundaries
            .iter()
            .enumerate()
            .all(|(expected, (sequence, _, _, _))| *sequence == expected as u64)
    );
    let settled = observer
        .boundaries
        .iter()
        .filter(|(_, kind, _, _)| *kind == CodingQualificationBoundaryKind::ToolResultSettled)
        .collect::<Vec<_>>();
    assert_eq!(
        settled[0].3.as_ref().unwrap()["candidate"],
        "int value(void) { return 37; }"
    );
    assert_eq!(settled[1].3.as_ref().unwrap()["verifier_status"], "passed");
}

#[test]
fn observer_failure_stops_before_inference_and_is_retained_fail_closed() {
    let mut adapter = ScriptedAdapter::new([ScriptedTurn::Final("DONE")]);
    let mut environment = FixtureEnvironment::new();
    let mut observer = RecordingObserver {
        boundaries: Vec::new(),
        fail_once_at: Some(CodingQualificationBoundaryKind::InitialState),
    };

    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );

    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::IncrementalEvidence {
            boundary: CodingQualificationBoundaryKind::InitialState,
            prior_failure_kind: None,
            ..
        })
    ));
    assert!(adapter.requests.is_empty());
    assert_eq!(
        observer
            .boundaries
            .iter()
            .map(|(_, kind, _, _)| *kind)
            .collect::<Vec<_>>(),
        vec![
            CodingQualificationBoundaryKind::InitialState,
            CodingQualificationBoundaryKind::Terminal,
        ]
    );
}

#[test]
fn repeated_authoritative_non_progress_is_retained_beyond_three_and_can_recover() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.non_progress_signature = Some(json!({
        "kind": "fixture_failed_route_v1",
        "verification_failure": "same_independent_failure",
        "required_repair": "choose_a_distinct_route"
    }));

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.model_turns, 7);
    assert_eq!(report.tool_calls, 6);
    assert_eq!(environment.calls, 6);
    assert_eq!(report.non_progress_signatures.len(), 5);
    assert_eq!(report.non_progress_signatures[4].occurrence, 5);
    assert_eq!(
        report
            .trajectory
            .as_ref()
            .unwrap()
            .repeated_non_progress_routes,
        1
    );
}

#[test]
fn exact_current_turn_constraint_is_validated_hash_bound_and_then_released() {
    let arguments = json!({"path": "src/value.c", "content": "int value(void) { return 37; }"});
    let constraint = ToolCallConstraint {
        name: "repository_replace".to_owned(),
        arguments: arguments.clone(),
    };
    let mut adapter = ScriptedAdapter::new([
        call("repository_replace", arguments),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.constraint = Some(constraint.clone());
    let definition_bytes = serde_json::to_vec(
        environment
            .definitions
            .iter()
            .find(|definition| definition.name == constraint.name)
            .expect("fixture definition"),
    )
    .expect("definition JSON");
    let constraint_bytes = serde_json::to_vec(&constraint).expect("constraint JSON");

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.tool_call_constraints.len(), 1);
    let evidence = &report.tool_call_constraints[0];
    assert_eq!(evidence.model_turn, 1);
    assert_eq!(evidence.request_id, adapter.requests[0].request_id);
    assert_eq!(
        evidence.definition_sha256,
        Sha256Digest::hash(&definition_bytes)
    );
    assert_eq!(
        evidence.constraint_sha256,
        Sha256Digest::hash(&constraint_bytes)
    );
    assert_eq!(evidence.constraint, constraint);
    assert_eq!(adapter.requests[0].tool_call_constraint, Some(constraint));
    assert!(adapter.requests[1].tool_call_constraint.is_none());
}

#[test]
fn model_cannot_execute_a_base_valid_call_that_differs_from_exact_constraint() {
    let required = ToolCallConstraint {
        name: "repository_replace".to_owned(),
        arguments: json!({
            "path": "src/value.c",
            "content": "int value(void) { return 37; }"
        }),
    };
    let mut adapter = ScriptedAdapter::new([call(
        "repository_replace",
        json!({
            "path": "src/value.c",
            "content": "int value(void) { return 7; }"
        }),
    )]);
    let mut environment = FixtureEnvironment::new();
    environment.constraint = Some(required.clone());
    let mut bounded = scenario();
    bounded.max_model_turns = 1;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &bounded, &mut || false);

    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::ModelTurnBudgetExceeded)
    );
    assert_eq!(environment.calls, 0);
    assert_eq!(environment.constraint, Some(required.clone()));
    assert_eq!(report.tool_call_constraints[0].constraint, required);
    assert!(matches!(
        report.transcript.last().map(|message| message.content.as_slice()),
        Some([ContentPart::ToolResult { result, .. }])
            if result["error_code"] == "tool_call_constraint_mismatch"
                && result["required_arguments"]["content"]
                    == "int value(void) { return 37; }"
    ));
}

#[test]
fn invalid_exact_constraint_fails_before_model_inference() {
    let mut adapter = ScriptedAdapter::new([]);
    let mut environment = FixtureEnvironment::new();
    environment.constraint = Some(ToolCallConstraint {
        name: "repository_read".to_owned(),
        arguments: json!({"path": "invented/outside.c"}),
    });

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::ToolDefinitionsChanged { ref detail })
            if detail.contains("violates its base schema")
    ));
    assert_eq!(report.model_turns, 0);
    assert!(adapter.requests.is_empty());
    assert!(report.tool_call_constraints.is_empty());
}

#[test]
fn authoritative_progress_updates_steer_each_unsettled_step() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.progress_behavior = ProgressBehavior::Normal;
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.progress_updates.len(), 3);
    assert!(matches!(
        adapter.requests[1].messages.last().map(|message| message.content.as_slice()),
        Some([ContentPart::Text(text)])
            if text.contains("AUTHORITATIVE PROGRESS UPDATE")
                && text.contains("repository_replace")
    ));
    assert!(matches!(
        adapter.requests[3].messages.last().map(|message| message.content.as_slice()),
        Some([ContentPart::Text(text)])
            if text.contains("AUTHORITATIVE PROGRESS UPDATE")
                && text.contains("repository_test")
    ));
    assert!(matches!(
        adapter.requests[2]
            .messages
            .last()
            .map(|message| message.role),
        Some(ModelRole::Tool)
    ));
}

#[test]
fn oversized_progress_update_fails_after_retaining_the_settled_tool_result() {
    let mut adapter =
        ScriptedAdapter::new([call("repository_read", json!({"path": "src/value.c"}))]);
    let mut environment = FixtureEnvironment::new();
    environment.progress_behavior = ProgressBehavior::Oversized;
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::ProgressUpdateOversized)
    );
    assert_eq!(report.tool_calls, 1);
    assert_eq!(report.progress_updates.len(), 0);
    assert!(matches!(
        report.transcript.last().map(|message| message.role),
        Some(ModelRole::Tool)
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn authoritative_checkpoints_reduce_only_the_model_view_and_retain_exact_history() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ])
    .with_input_tokens(100);
    let mut environment = FixtureEnvironment::new();
    let handoff_note = CodingHandoffNote {
        step_id: "repair_value".to_owned(),
        status: CodingStepDisplayStatus::InProgress,
        last_action: "repository_read src/value.c".to_owned(),
        result: "source inspected".to_owned(),
        next_action: "replace the returned value".to_owned(),
        blocker: None,
    };
    environment.handoff_note = Some(handoff_note.clone());
    let mut compacting = scenario();
    compacting.context_checkpoint_trigger_tokens = Some(100);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.transcript.len(), 9);
    assert_eq!(report.context_checkpoints.len(), 3);
    assert_eq!(
        report
            .context_checkpoints
            .iter()
            .map(|checkpoint| checkpoint.checkpoint["settled_call_count"]
                .as_u64()
                .expect("settled call count"))
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(adapter.requests[0].messages.len(), 2);
    assert!(
        adapter.requests[1..]
            .iter()
            .all(|request| request.messages.len() == 4)
    );
    assert_eq!(
        adapter
            .requests
            .iter()
            .map(|request| request.historical_tool_names.clone())
            .collect::<Vec<_>>(),
        vec![
            Vec::<String>::new(),
            vec!["repository_read".to_owned()],
            vec!["repository_replace".to_owned()],
            vec!["repository_test".to_owned()],
        ]
    );
    for (index, checkpoint) in report.context_checkpoints.iter().enumerate() {
        let source = serde_json::to_vec(&report.transcript[..checkpoint.source_message_count])
            .expect("source transcript JSON");
        let state = serde_json::to_vec(&checkpoint.checkpoint).expect("checkpoint JSON");
        assert_eq!(
            checkpoint.source_transcript_sha256,
            Sha256Digest::hash(&source)
        );
        assert_eq!(checkpoint.checkpoint_sha256, Sha256Digest::hash(&state));
        assert_eq!(
            checkpoint.continuity_note_source_message_index,
            Some(2 + index * 2)
        );
        let exchange = serde_json::to_vec(&adapter.requests[index + 1].messages[2..4])
            .expect("bounded exchange JSON");
        assert_eq!(checkpoint.continuity_note_bytes, exchange.len());
        assert_eq!(
            checkpoint.continuity_note_sha256,
            Some(Sha256Digest::hash(&exchange))
        );
        assert_eq!(
            checkpoint.handoff_note_disposition,
            CodingHandoffNoteDisposition::Retained
        );
        assert_eq!(checkpoint.handoff_note.as_ref(), Some(&handoff_note));
        let encoded_note = serde_json::to_string(&handoff_note).expect("encode handoff note");
        assert_eq!(checkpoint.handoff_note_bytes, encoded_note.len());
        assert_eq!(
            checkpoint.handoff_note_sha256,
            Some(Sha256Digest::hash(encoded_note.as_bytes()))
        );
    }
    let final_context = &adapter.requests[3].messages[1];
    let encoded_note = serde_json::to_string(&handoff_note).expect("encode handoff note");
    assert_eq!(final_context.role, ModelRole::User);
    assert!(matches!(
        final_context.content.as_slice(),
        [ContentPart::Text(text)] if text.contains("fixture_checkpoint_v1")
            && text.contains("\"verifier_status\":\"passed\"")
            && text.contains("COMPACT HANDOFF NOTE")
            && text.contains(&encoded_note)
            && text.contains("when it is present and not `none`")
            && text.contains("catalog.search and catalog.load")
    ));
    assert_eq!(adapter.requests[3].messages[2].role, ModelRole::Assistant);
    assert!(adapter.requests[3].messages[2].content.is_empty());
    assert!(adapter.requests[3].messages[2].reasoning_content.is_none());
    assert_eq!(adapter.requests[3].messages[3].role, ModelRole::Tool);
}

#[test]
fn checkpoint_bounds_a_large_recent_tool_result_and_preserves_both_diagnostic_ends() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        ScriptedTurn::Final("DONE"),
    ])
    .with_input_tokens(100);
    let mut environment = FixtureEnvironment::new();
    environment.result_behavior = ResultBehavior::LargeDiagnostic;
    let mut compacting = scenario();
    compacting.context_checkpoint_trigger_tokens = Some(100);

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::VerifierNotPassed {
            status: CodingVerifierStatus::NotRun,
        })
    );
    assert_eq!(report.context_checkpoints.len(), 1);
    let checkpoint = &report.context_checkpoints[0];
    assert!(checkpoint.continuity_note_bytes <= 8 * 1024);
    let exact_result = match &report.transcript[3].content[0] {
        ContentPart::ToolResult { result, .. } => result,
        other => panic!("expected exact tool result, got {other:?}"),
    };
    assert!(
        exact_result
            .as_str()
            .is_some_and(|text| text.len() > 64 * 1024)
    );
    let bounded_result = match &adapter.requests[1].messages[3].content[0] {
        ContentPart::ToolResult { result, .. } => result,
        other => panic!("expected bounded tool result, got {other:?}"),
    };
    assert_eq!(
        bounded_result["kind"],
        "controller_bounded_recent_tool_result_v1"
    );
    assert_eq!(bounded_result["exact_result_retained"], false);
    assert!(
        bounded_result["head_excerpt"]
            .as_str()
            .is_some_and(|text| text.contains("HEAD_DIAGNOSTIC_SENTINEL"))
    );
    assert!(
        bounded_result["tail_excerpt"]
            .as_str()
            .is_some_and(|text| text.contains("TAIL_DIAGNOSTIC_SENTINEL"))
    );
    assert!(adapter.requests[1].messages[2].reasoning_content.is_none());
}

#[test]
fn checkpoint_never_falls_back_to_stale_evidence_when_latest_call_arguments_are_too_large() {
    let large_source = format!(
        "int value(void) {{ return 37; }} /*{}*/",
        "x".repeat(5 * 1024)
    );
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": large_source}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ])
    .with_input_tokens(100);
    let mut environment = FixtureEnvironment::new();
    let mut compacting = scenario();
    compacting.context_checkpoint_trigger_tokens = Some(100);

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::VerifierNotPassed {
            status: CodingVerifierStatus::Failed
        })
    ));
    assert_eq!(report.context_checkpoints.len(), 3);
    let after_large_call = &report.context_checkpoints[1];
    assert_eq!(after_large_call.continuity_note_source_message_index, None);
    assert_eq!(after_large_call.continuity_note_sha256, None);
    assert_eq!(after_large_call.continuity_note_bytes, 0);
    assert_eq!(adapter.requests[2].messages.len(), 2);
    assert!(adapter.requests[2].historical_tool_names.is_empty());
}

#[test]
fn invalid_or_oversized_handoff_notes_are_recorded_and_never_injected() {
    let cases = [
        (
            CodingHandoffNote {
                step_id: "active_step".to_owned(),
                status: CodingStepDisplayStatus::InProgress,
                last_action: "read source".to_owned(),
                result: "source inspected".to_owned(),
                next_action: "none".to_owned(),
                blocker: None,
            },
            CodingHandoffNoteDisposition::Invalid,
        ),
        (
            CodingHandoffNote {
                step_id: "active_step".to_owned(),
                status: CodingStepDisplayStatus::InProgress,
                last_action: "\"".repeat(96),
                result: "\"".repeat(96),
                next_action: "\"".repeat(192),
                blocker: None,
            },
            CodingHandoffNoteDisposition::Oversized,
        ),
    ];

    for (note, expected) in cases {
        let mut adapter = ScriptedAdapter::new([
            call("repository_read", json!({"path": "src/value.c"})),
            ScriptedTurn::Final("DONE"),
        ])
        .with_input_tokens(100);
        let mut environment = FixtureEnvironment::new();
        environment.handoff_note = Some(note);
        let mut compacting = scenario();
        compacting.context_checkpoint_trigger_tokens = Some(100);
        let report =
            qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

        assert_eq!(report.context_checkpoints.len(), 1);
        let checkpoint = &report.context_checkpoints[0];
        assert_eq!(checkpoint.handoff_note_disposition, expected);
        assert_eq!(checkpoint.handoff_note, None);
        assert_eq!(checkpoint.handoff_note_sha256, None);
        assert_eq!(checkpoint.handoff_note_bytes, 0);
        assert!(matches!(
            adapter.requests[1].messages[1].content.as_slice(),
            [ContentPart::Text(text)] if !text.contains("COMPACT HANDOFF NOTE")
        ));
    }
}

#[test]
fn checkpoint_uses_the_input_threshold_that_already_reserves_output_headroom() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        ScriptedTurn::Final("DONE"),
    ])
    .with_input_tokens(1_000);
    let mut environment = FixtureEnvironment::new();
    environment.status = CodingVerifierStatus::Passed;
    let mut compacting = scenario();
    compacting.context_checkpoint_trigger_tokens = Some(1_000);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.context_checkpoints.len(), 1);
    assert_eq!(report.context_checkpoints[0].observed_input_tokens, 1_000);
    assert_eq!(adapter.requests[1].messages.len(), 4);
}

#[test]
fn checkpoint_trigger_is_not_reduced_by_the_already_reserved_output_bound() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        ScriptedTurn::Final("DONE"),
    ])
    .with_input_tokens(500)
    .with_preflight_tokens([500, 500]);
    let mut environment = FixtureEnvironment::new();
    environment.status = CodingVerifierStatus::Passed;
    let mut compacting = scenario();
    compacting.max_output_tokens_per_turn = 2_048;
    compacting.context_budget_tokens = 4_096;
    compacting.context_checkpoint_trigger_tokens = Some(1_000);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert!(report.context_checkpoints.is_empty());
    assert_eq!(adapter.requests.len(), 2);
    assert_eq!(adapter.preflight_requests.len(), 2);
    assert!(report.request_preflights.iter().all(|preflight| {
        preflight.disposition == local_ai_controller::CodingRequestPreflightDisposition::Admitted
    }));
}

#[test]
fn exact_next_request_preflight_compacts_a_large_tool_result_before_inference() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        ScriptedTurn::Final("DONE"),
    ])
    .with_preflight_tokens([100, 8_000, 200]);
    let mut environment = FixtureEnvironment::new();
    environment.status = CodingVerifierStatus::Passed;
    let mut compacting = scenario();
    compacting.context_checkpoint_trigger_tokens = Some(1_000);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(adapter.requests.len(), 2);
    assert_eq!(adapter.preflight_requests.len(), 3);
    assert_eq!(report.context_checkpoints.len(), 1);
    assert_eq!(report.context_checkpoints[0].observed_input_tokens, 8_000);
    assert_eq!(report.request_preflights.len(), 3);
    assert_eq!(
        report.request_preflights[1].disposition,
        local_ai_controller::CodingRequestPreflightDisposition::CheckpointRequired
    );
    assert_eq!(
        report.request_preflights[2].disposition,
        local_ai_controller::CodingRequestPreflightDisposition::Admitted
    );
    assert_ne!(
        report.request_preflights[1].request_sha256,
        report.request_preflights[2].request_sha256
    );
    assert_eq!(adapter.requests[1].messages.len(), 4);
}

#[test]
fn exact_preflight_rejects_an_oversized_request_before_provider_inference() {
    let mut adapter =
        ScriptedAdapter::new([ScriptedTurn::Final("DONE")]).with_preflight_tokens([8_000]);
    let mut environment = FixtureEnvironment::new();
    environment.status = CodingVerifierStatus::Passed;
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::ContextBudgetExceeded {
            input_tokens: 8_000,
            max_output_tokens: 512,
            context_budget_tokens: 8_192,
        })
    );
    assert_eq!(report.model_turns, 0);
    assert!(adapter.requests.is_empty());
    assert_eq!(report.request_preflights.len(), 1);
    assert_eq!(
        report.request_preflights[0].disposition,
        local_ai_controller::CodingRequestPreflightDisposition::RejectedContextCapacity
    );
    assert_eq!(
        classify_coding_episode(&report),
        CodingEpisodeDisposition::CannotExecute
    );
}

#[test]
fn unchanged_checkpoint_recompacts_when_context_pressure_returns() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ])
    .with_input_tokens(100);
    let mut environment = FixtureEnvironment::new();
    environment.checkpoint_tracks_all_calls = false;
    let mut compacting = scenario();
    compacting.context_checkpoint_trigger_tokens = Some(100);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.repeated_failure_recoveries, 0);
    assert_eq!(report.transcript.len(), 11);
    assert_eq!(report.context_checkpoints.len(), 4);
    assert_eq!(
        report
            .context_checkpoints
            .iter()
            .map(|checkpoint| checkpoint.checkpoint["settled_call_count"]
                .as_u64()
                .expect("settled call count"))
            .collect::<Vec<_>>(),
        vec![0, 0, 1, 2]
    );
    assert_eq!(adapter.requests[0].messages.len(), 2);
    assert!(
        adapter.requests[1..]
            .iter()
            .all(|request| request.messages.len() == 4)
    );
}

#[test]
fn configured_checkpoint_fails_closed_when_environment_cannot_reconstruct_state() {
    let mut adapter = ScriptedAdapter::new([
        call(TOOL_LOAD, json!({"name": TOOL_LATE})),
        call(TOOL_LATE, json!({})),
    ])
    .with_input_tokens(100);
    let mut environment = DynamicToolEnvironment::new();
    let mut compacting = scenario();
    compacting.context_checkpoint_trigger_tokens = Some(100);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &compacting, &mut || false);

    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::ContextCheckpointUnavailable)
    );
    assert_eq!(report.model_turns, 1);
    assert_eq!(report.tool_calls, 1);
}

#[test]
fn refreshes_deferred_tool_definitions_between_model_turns() {
    let mut adapter = ScriptedAdapter::new([
        call(TOOL_LOAD, json!({"name": TOOL_LATE})),
        call(TOOL_LATE, json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = DynamicToolEnvironment::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed());
    assert_eq!(adapter.requests.len(), 3);
    assert_eq!(adapter.requests[0].tools.len(), 1);
    assert_eq!(adapter.requests[0].tools[0].name, TOOL_LOAD);
    assert_eq!(adapter.requests[1].tools.len(), 2);
    assert!(
        adapter.requests[1]
            .tools
            .iter()
            .any(|definition| definition.name == TOOL_LATE)
    );
    assert_eq!(adapter.requests[2].tools.len(), 2);
    assert!(adapter.requests[0].historical_tool_names.is_empty());
    assert_eq!(adapter.requests[1].historical_tool_names, [TOOL_LOAD]);
    assert_eq!(
        adapter.requests[2].historical_tool_names,
        [TOOL_LATE, TOOL_LOAD]
    );
}

#[test]
fn failed_test_is_observation_and_model_can_repair() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 7; }"}),
        ),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed());
    assert_eq!(environment.calls, 4);
    let first_test_result = &adapter.requests[2].messages[5].content;
    assert!(matches!(
        first_test_result[0],
        ContentPart::ToolResult { .. }
    ));
}

#[test]
fn opted_in_execution_failure_is_observed_and_model_can_repair() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.recoverable_failures_remaining = 1;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(environment.calls, 3);
    assert_eq!(report.tool_calls, 3);
    assert_eq!(report.repair_problems.len(), 1);
    assert_eq!(report.repair_problems[0].repair_attempt, 0);
    assert!(adapter.requests[1].messages.iter().any(|message| {
        matches!(
            message.content.as_slice(),
            [ContentPart::ToolResult { result, .. }]
                if result["status"] == "failed"
                    && result["error_code"] == "fixture_model_correctable"
                    && result["recoverable"] == true
        )
    }));
}

#[test]
fn one_recoverable_tool_lineage_continues_beyond_three_and_can_succeed() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 1; }"}),
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 2; }"}),
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 3; }"}),
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 4; }"}),
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.recoverable_failures_remaining = 4;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(environment.calls, 6);
    assert_eq!(report.model_turns, 7);
    assert_eq!(report.tool_calls, 6);
    assert_eq!(report.repair_problems.len(), 4);
    assert_eq!(report.repair_problems[0].repair_attempt, 0);
    assert_eq!(report.repair_problems[3].repair_attempt, 3);
    assert_eq!(report.repair_problems[3].repairs_remaining, None);
    assert_eq!(adapter.requests.len(), 7);
}

#[test]
fn third_recoverable_tool_correction_may_succeed() {
    let mut adapter = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 1; }"}),
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 2; }"}),
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 3; }"}),
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.recoverable_failures_remaining = 3;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(environment.calls, 5);
    assert_eq!(report.repair_problems.len(), 3);
    assert_eq!(report.repair_problems[2].repair_attempt, 2);
    assert_eq!(report.repair_problems[2].repairs_remaining, None);
}

#[test]
fn three_identical_opted_in_execution_failures_remain_recoverable() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.recoverable_failures_remaining = 3;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(environment.calls, 5);
    assert_eq!(report.model_turns, 6);
    assert_eq!(report.tool_calls, 5);
    assert_eq!(report.repeated_failure_recoveries, 1);
    assert_eq!(adapter.requests.len(), 6);
}

#[test]
fn malformed_recoverable_execution_projection_stops_fail_closed() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.recoverable_failures_remaining = 1;
    environment.invalid_recoverable_projection = true;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::ToolExecution {
            name: "repository_read".to_owned(),
            detail: "environment returned an invalid recoverable execution-failure observation"
                .to_owned(),
        })
    );
    assert_eq!(environment.calls, 1);
    assert_eq!(report.model_turns, 1);
    assert_eq!(report.tool_calls, 1);
    assert_eq!(adapter.requests.len(), 1);
}

#[test]
fn repeated_identical_failures_receive_a_no_progress_recovery() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_test", json!({})),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.repeated_failure_recoveries, 1);
    assert!(matches!(
        adapter.requests[2].messages.last().map(|message| message.content.as_slice()),
        Some([ContentPart::Text(text)])
            if text.contains("same failed observation") && text.contains("do not repeat")
    ));
}

#[test]
fn three_identical_failed_results_do_not_end_the_assignment() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_test", json!({})),
        call("repository_test", json!({})),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.model_turns, 6);
    assert_eq!(report.tool_calls, 5);
    assert_eq!(report.repeated_failure_recoveries, 1);
    assert_eq!(adapter.requests.len(), 6);
}

#[test]
fn changed_candidates_retain_history_beyond_three_without_a_retry_cap() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 1; }"}),
        ),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 2; }"}),
        ),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 3; }"}),
        ),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 4; }"}),
        ),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.repair_problem_enabled = true;
    let mut scenario = scenario();
    scenario.max_model_turns = 16;
    scenario.max_tool_calls = 16;
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.model_turns, 12);
    assert_eq!(report.tool_calls, 11);
    assert_eq!(environment.calls, 11);
    assert_eq!(environment.verification_attempts, 6);
    assert_eq!(report.repair_problems.len(), 5);
    assert_eq!(report.repair_problems[0].repair_attempt, 0);
    assert_eq!(report.repair_problems[0].repairs_remaining, None);
    assert_eq!(report.repair_problems[4].repair_attempt, 4);
    assert_eq!(report.repair_problems[4].repairs_remaining, None);
    let trajectory = report.trajectory.as_ref().expect("trajectory");
    assert_eq!(trajectory.schema_version, 4);
    assert_eq!(trajectory.repair_problem_observations, 5);
    assert_eq!(trajectory.failed_repair_attempts, 4);
    assert_eq!(trajectory.exhausted_repair_lineages, 0);
}

#[test]
fn third_repair_may_pass_and_settle_the_lineage() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 1; }"}),
        ),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 2; }"}),
        ),
        call("repository_test", json!({})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.repair_problem_enabled = true;
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(environment.verification_attempts, 4);
    assert_eq!(report.repair_problems.len(), 3);
    assert_eq!(report.repair_problems[2].repair_attempt, 2);
    assert_eq!(report.repair_problems[2].repairs_remaining, None);
    assert_eq!(
        report
            .trajectory
            .as_ref()
            .expect("trajectory")
            .exhausted_repair_lineages,
        0
    );
}

#[test]
fn reads_of_one_failed_state_do_not_consume_repair_attempts() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_test", json!({})),
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.repair_problem_enabled = true;
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.repair_problems.len(), 1);
    assert_eq!(report.repair_problems[0].repair_attempt, 0);
    assert_eq!(report.repair_problems[0].repairs_remaining, None);
}

#[test]
fn malformed_or_oversized_repair_problem_observations_stop_fail_closed() {
    let mut invalid_adapter =
        ScriptedAdapter::new([call("repository_read", json!({"path": "src/value.c"}))]);
    let mut invalid_environment = FixtureEnvironment::new();
    invalid_environment.repair_problem_override = Some(CodingRepairProblemObservation {
        lineage: json!({}),
        observation: json!({"kind": "not_a_failed_verifier"}),
    });
    let invalid = qualify_coding_environment(
        &mut invalid_adapter,
        &mut invalid_environment,
        &scenario(),
        &mut || false,
    );
    assert_eq!(
        invalid.failure,
        Some(CodingQualificationFailure::InvalidRepairProblemObservation)
    );
    assert!(invalid.repair_problems.is_empty());

    let mut oversized_adapter =
        ScriptedAdapter::new([call("repository_read", json!({"path": "src/value.c"}))]);
    let mut oversized_environment = FixtureEnvironment::new();
    oversized_environment.status = CodingVerifierStatus::Failed;
    oversized_environment.repair_problem_override = Some(CodingRepairProblemObservation {
        lineage: json!({"kind": "x".repeat(16 * 1024 + 1)}),
        observation: json!({"kind": "oversized_verifier_observation"}),
    });
    let oversized = qualify_coding_environment(
        &mut oversized_adapter,
        &mut oversized_environment,
        &scenario(),
        &mut || false,
    );
    assert_eq!(
        oversized.failure,
        Some(CodingQualificationFailure::RepairProblemObservationOversized)
    );
    assert!(oversized.repair_problems.is_empty());
}

#[test]
fn independent_reads_can_share_a_turn_without_relaxing_mutations() {
    let mut adapter = ScriptedAdapter::new([
        ScriptedTurn::ParallelReads,
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed());
    assert_eq!(report.model_turns, 4);
    assert_eq!(report.tool_calls, 4);
    assert_eq!(environment.calls, 4);
    let linked_results = adapter.requests[1]
        .messages
        .iter()
        .flat_map(|message| &message.content)
        .filter(|part| matches!(part, ContentPart::ToolResult { .. }))
        .count();
    assert_eq!(linked_results, 2);
}

#[test]
fn completion_requires_a_passed_verifier_and_exact_final_text() {
    let mut early = ScriptedAdapter::new([ScriptedTurn::Final("DONE")]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut early, &mut environment, &scenario(), &mut || false);
    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::VerifierNotPassed {
            status: CodingVerifierStatus::NotRun
        })
    );

    let mut wrong_final = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("finished"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut wrong_final, &mut environment, &scenario(), &mut || {
            false
        });
    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::FinalTextMismatch)
    );
}

#[test]
fn invalid_arguments_are_observed_repaired_and_never_reach_the_environment() {
    let mut invalid = ScriptedAdapter::new([
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": 37}),
        ),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut invalid, &mut environment, &scenario(), &mut || false);

    assert!(report.passed());
    assert_eq!(report.tool_calls, 3);
    assert_eq!(environment.calls, 2);
    let recovery = &invalid.requests[1].messages[3].content[0];
    let ContentPart::ToolResult { result, .. } = recovery else {
        panic!("schema error must be a linked tool result");
    };
    assert_eq!(result["status"], "failed");
    assert_eq!(result["error_code"], "invalid_tool_arguments");
    assert_eq!(result["recoverable"], true);
}

#[test]
fn unknown_tools_never_reach_the_environment() {
    let mut unknown = ScriptedAdapter::new([call("terminal", json!({}))]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut unknown, &mut environment, &scenario(), &mut || false);
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::UnknownTool { .. })
    ));
    assert_eq!(environment.calls, 0);
}

#[test]
fn infrastructure_failure_and_oversized_result_are_not_retried() {
    let mut failed = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.result_behavior = ResultBehavior::InfrastructureFailure;
    let report =
        qualify_coding_environment(&mut failed, &mut environment, &scenario(), &mut || false);
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::ToolExecution { .. })
    ));
    assert_eq!(failed.requests.len(), 1);

    let mut oversized =
        ScriptedAdapter::new([call("repository_read", json!({"path": "src/value.c"}))]);
    let mut environment = FixtureEnvironment::new();
    environment.result_behavior = ResultBehavior::Oversized;
    let report =
        qualify_coding_environment(&mut oversized, &mut environment, &scenario(), &mut || false);
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::ToolResultOversized { .. })
    ));
    assert_eq!(oversized.requests.len(), 1);
}

#[test]
fn controller_stops_on_an_evidence_bound_unrecoverable_tool_result() {
    let mut adapter = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
    ]);
    let mut environment = FixtureEnvironment::new();
    environment.result_behavior = ResultBehavior::Unrecoverable;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::UnrecoverableToolResult {
            name: "repository_read".to_owned(),
            error_code: "fixture_unrecoverable".to_owned(),
        })
    );
    assert_eq!(report.model_turns, 1);
    assert_eq!(report.tool_calls, 1);
    assert_eq!(report.verifier_status, CodingVerifierStatus::Failed);
    assert_eq!(environment.calls, 1);
    assert_eq!(adapter.requests.len(), 1);
    assert!(matches!(
        report.transcript.last().map(|message| message.content.as_slice()),
        Some([ContentPart::ToolResult { result, .. }])
            if result["status"] == "failed"
                && result["recoverable"] == false
                && result["evidence"] == "retained"
    ));
}

#[test]
fn unsafe_parallel_mutation_is_rejected_atomically_then_corrected() {
    let mut adapter = ScriptedAdapter::new([
        ScriptedTurn::ParallelMixed,
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed());
    assert_eq!(report.model_turns, 4);
    assert_eq!(report.tool_calls, 4);
    assert_eq!(environment.calls, 2);
    let correction_request = &adapter.requests[1];
    let rejected_tool_messages = correction_request
        .messages
        .iter()
        .filter(|message| message.role == ModelRole::Tool)
        .collect::<Vec<_>>();
    assert_eq!(rejected_tool_messages.len(), 2);
    assert!(rejected_tool_messages.iter().all(|message| {
        matches!(
            message.content.as_slice(),
            [ContentPart::ToolResult { result, .. }]
                if result["error_code"] == "unsafe_parallel_tool_batch"
        )
    }));
    let rejected_results: Vec<&Value> = report
        .transcript
        .iter()
        .flat_map(|message| &message.content)
        .filter_map(|part| match part {
            ContentPart::ToolResult { result, .. }
                if result["error_code"] == "unsafe_parallel_tool_batch" =>
            {
                Some(result)
            }
            _ => None,
        })
        .collect();
    assert_eq!(rejected_results.len(), 2);
    assert!(rejected_results.iter().all(|result| {
        result["status"] == "failed"
            && result["recoverable"] == true
            && result["batch_count"] == 2
            && result["correction_attempt"] == 0
            && result["route_open"] == true
            && result.get("corrections_remaining").is_none()
    }));
    let trajectory = report.trajectory.as_ref().expect("trajectory retained");
    assert_eq!(trajectory.actions.proposed, 4);
    assert_eq!(trajectory.actions.settled_failed, 2);
    assert_eq!(trajectory.actions.settled_succeeded, 2);
    assert_eq!(
        trajectory.actions.failure_codes["unsafe_parallel_tool_batch"],
        2
    );
}

#[test]
fn fourth_unsafe_parallel_mutation_batch_remains_recoverable() {
    let mut adapter = ScriptedAdapter::new([
        ScriptedTurn::ParallelMixed,
        ScriptedTurn::ParallelMixed,
        ScriptedTurn::ParallelMixed,
        ScriptedTurn::ParallelMixed,
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let mut scenario = scenario();
    scenario.max_model_turns = 16;
    scenario.max_tool_calls = 16;

    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario, &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.model_turns, 7);
    assert_eq!(report.tool_calls, 10);
    assert_eq!(environment.calls, 2);
    let attempts: Vec<u64> = report
        .transcript
        .iter()
        .flat_map(|message| &message.content)
        .filter_map(|part| match part {
            ContentPart::ToolResult { result, .. }
                if result["error_code"] == "unsafe_parallel_tool_batch" =>
            {
                result["correction_attempt"].as_u64()
            }
            _ => None,
        })
        .collect();
    assert_eq!(attempts, [0, 0, 1, 1, 2, 2, 3, 3]);
    assert_eq!(
        report
            .trajectory
            .as_ref()
            .expect("trajectory retained")
            .actions
            .unsettled,
        0
    );
}

#[test]
fn cancellation_duplicates_and_budgets_fail_closed() {
    let mut cancelled = ScriptedAdapter::new([ScriptedTurn::Final("DONE")]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut cancelled, &mut environment, &scenario(), &mut || true);
    assert_eq!(report.failure, Some(CodingQualificationFailure::Cancelled));
    assert!(cancelled.requests.is_empty());

    let mut bounded_parallel_scenario = scenario();
    bounded_parallel_scenario.max_tool_calls = 1;
    let mut bounded_parallel = ScriptedAdapter::new([ScriptedTurn::ParallelReads]);
    let mut environment = FixtureEnvironment::new();
    let report = qualify_coding_environment(
        &mut bounded_parallel,
        &mut environment,
        &bounded_parallel_scenario,
        &mut || false,
    );
    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::ToolCallBudgetExceeded)
    );
    assert_eq!(environment.calls, 0);

    let call_id = MessageId::new();
    let repeated = || ScriptedTurn::Tool {
        call_id,
        name: "repository_read",
        arguments: json!({"path": "src/value.c"}),
    };
    let mut duplicate = ScriptedAdapter::new([repeated(), repeated()]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut duplicate, &mut environment, &scenario(), &mut || false);
    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::DuplicateToolCallId { call_id })
    );
    assert_eq!(environment.calls, 1);

    let mut bounded_scenario = scenario();
    bounded_scenario.max_tool_calls = 1;
    let mut bounded = ScriptedAdapter::new([
        call("repository_read", json!({"path": "src/value.c"})),
        call("repository_read", json!({"path": "src/value.c"})),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report = qualify_coding_environment(
        &mut bounded,
        &mut environment,
        &bounded_scenario,
        &mut || false,
    );
    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::ToolCallBudgetExceeded)
    );
    assert_eq!(environment.calls, 1);

    let mut invalid_reasoning = scenario();
    invalid_reasoning.max_reasoning_tokens_per_turn =
        Some(invalid_reasoning.max_output_tokens_per_turn + 1);
    let mut rejected = ScriptedAdapter::new([ScriptedTurn::Final("DONE")]);
    let mut environment = FixtureEnvironment::new();
    let report = qualify_coding_environment(
        &mut rejected,
        &mut environment,
        &invalid_reasoning,
        &mut || false,
    );
    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::InvalidScenario {
            detail: "reasoning-token bound exceeds the per-turn output bound".to_owned(),
        })
    );
    assert!(rejected.requests.is_empty());
}

#[test]
fn adapter_and_finish_failures_are_classified() {
    let mut failed = ScriptedAdapter::new([ScriptedTurn::Fail]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut failed, &mut environment, &scenario(), &mut || false);
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::Adapter { .. })
    ));

    for (finish, expected) in [
        (
            FinishReason::Cancelled,
            CodingQualificationFailure::Cancelled,
        ),
        (
            FinishReason::RuntimeError,
            CodingQualificationFailure::RuntimeError,
        ),
    ] {
        let mut adapter = ScriptedAdapter::new([ScriptedTurn::Finish(finish)]);
        let mut environment = FixtureEnvironment::new();
        let report =
            qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);
        assert_eq!(report.failure, Some(expected));
    }

    let mut output_limited = ScriptedAdapter::new([
        ScriptedTurn::Finish(FinishReason::OutputLimit),
        ScriptedTurn::Finish(FinishReason::OutputLimit),
        ScriptedTurn::Finish(FinishReason::OutputLimit),
        ScriptedTurn::Finish(FinishReason::OutputLimit),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report = qualify_coding_environment(
        &mut output_limited,
        &mut environment,
        &scenario(),
        &mut || false,
    );
    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.output_limit_recoveries, 4);
}

#[test]
fn incomplete_call_metadata_is_finish_identity_digest_and_cardinality_bound() {
    let arguments = "{\"content\":\"prefix".to_owned();
    let valid_fragment = IncompleteToolCall {
        call_id: MessageId::new(),
        name: "draft.append".to_owned(),
        arguments_sha256: Sha256Digest::hash(arguments.as_bytes()),
        arguments_bytes: u64::try_from(arguments.len()).expect("arguments length"),
        arguments,
    };

    let mut contradictory = ScriptedAdapter::new([ScriptedTurn::IncompleteMetadata {
        finish_reason: FinishReason::Stop,
        fragments: vec![valid_fragment.clone()],
    }]);
    let mut environment = FixtureEnvironment::new();
    let report = qualify_coding_environment(
        &mut contradictory,
        &mut environment,
        &scenario(),
        &mut || false,
    );
    assert_eq!(
        report.failure,
        Some(CodingQualificationFailure::ContradictoryFinishReason)
    );

    let mut multiple = ScriptedAdapter::new([ScriptedTurn::IncompleteMetadata {
        finish_reason: FinishReason::OutputLimit,
        fragments: vec![valid_fragment.clone(), valid_fragment.clone()],
    }]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut multiple, &mut environment, &scenario(), &mut || false);
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::InvalidIncompleteToolCall { .. })
    ));

    let mut corrupt_fragment = valid_fragment;
    corrupt_fragment.arguments_sha256 = Sha256Digest::hash(b"different");
    let mut corrupt = ScriptedAdapter::new([ScriptedTurn::IncompleteMetadata {
        finish_reason: FinishReason::OutputLimit,
        fragments: vec![corrupt_fragment],
    }]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut corrupt, &mut environment, &scenario(), &mut || false);
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::InvalidIncompleteToolCall { .. })
    ));
    assert_eq!(environment.calls, 0);
}

#[test]
fn adapter_failure_after_controller_cancellation_is_classified_as_cancelled() {
    let mut failed = ScriptedAdapter::new([ScriptedTurn::Fail]);
    let mut environment = FixtureEnvironment::new();
    let mut polls = 0_u8;
    let report =
        qualify_coding_environment(&mut failed, &mut environment, &scenario(), &mut || {
            polls = polls.saturating_add(1);
            polls > 1
        });
    assert_eq!(report.failure, Some(CodingQualificationFailure::Cancelled));
    assert_eq!(report.model_turns, 1);
    assert_eq!(failed.requests.len(), 1);
}

#[test]
fn one_output_limited_turn_recovers_into_the_normal_tool_loop() {
    let mut adapter = ScriptedAdapter::new([
        ScriptedTurn::Finish(FinishReason::OutputLimit),
        call(
            "repository_replace",
            json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
        ),
        call("repository_test", json!({})),
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = FixtureEnvironment::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.output_limit_recoveries, 1);
    assert_eq!(report.responses.len(), 4);
    assert!(matches!(
        adapter.requests[1].messages.last().map(|message| message.content.as_slice()),
        Some([ContentPart::Text(text)]) if text.contains("No incomplete tool proposal was executed")
    ));
}

struct DraftRecoveryEnvironment {
    definitions: Vec<ToolDefinition>,
    status: CodingVerifierStatus,
    prepared: usize,
    declined: usize,
    executed: usize,
    prepared_content: String,
}

impl DraftRecoveryEnvironment {
    fn new() -> Self {
        Self {
            definitions: vec![tool(
                "draft.append",
                "Append one bounded controller-recovered staged-draft prefix",
                json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "draft_id": {"const": "draft-fixture"},
                        "expected_version": {"const": 3},
                        "expected_offset": {"const": 4096},
                        "expected_workspace_revision": {"const": "revision-fixture"},
                        "content": {"type": "string", "minLength": 1, "maxLength": 4096}
                    },
                    "required": [
                        "draft_id", "expected_version", "expected_offset",
                        "expected_workspace_revision", "content"
                    ],
                    "additionalProperties": false
                }),
            )],
            status: CodingVerifierStatus::NotRun,
            prepared: 0,
            declined: 0,
            executed: 0,
            prepared_content: "complete UTF-8 prefix".to_owned(),
        }
    }
}

impl CodingQualificationEnvironment for DraftRecoveryEnvironment {
    type Error = io::Error;

    fn tool_definitions(&self) -> &[ToolDefinition] {
        &self.definitions
    }

    fn execute(
        &mut self,
        call: &ToolCallProposal,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        assert_eq!(call.name, "draft.append");
        assert_eq!(call.arguments["content"], self.prepared_content);
        self.executed += 1;
        self.status = CodingVerifierStatus::Passed;
        Ok(json!({
            "status": "passed",
            "workspace_mutated": false,
            "recovery": {
                "kind": "output_limited_draft_append_utf8_prefix",
                "staged_bytes": 21
            }
        }))
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.status
    }

    fn prepare_output_limited_tool_call(
        &mut self,
        fragment: &IncompleteToolCall,
    ) -> Result<Option<ToolCallProposal>, Self::Error> {
        assert_eq!(fragment.name, "draft.append");
        self.prepared += 1;
        if fragment.arguments == "{\"content\":123" {
            self.declined += 1;
            return Ok(None);
        }
        assert_eq!(fragment.arguments, "{\"content\":\"complete UTF-8 prefix");
        Ok(Some(ToolCallProposal {
            call_id: fragment.call_id,
            name: fragment.name.clone(),
            arguments: json!({
                "draft_id": "draft-fixture",
                "expected_version": 3,
                "expected_offset": 4096,
                "expected_workspace_revision": "revision-fixture",
                "content": self.prepared_content
            }),
        }))
    }
}

#[test]
fn valid_recovery_is_attempted_after_two_output_limited_turns_without_progress() {
    let mut adapter = ScriptedAdapter::new([
        ScriptedTurn::Finish(FinishReason::OutputLimit),
        ScriptedTurn::IncompleteDraft {
            call_id: MessageId::new(),
            arguments: "{\"content\":123".to_owned(),
        },
        ScriptedTurn::IncompleteDraft {
            call_id: MessageId::new(),
            arguments: "{\"content\":\"complete UTF-8 prefix".to_owned(),
        },
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = DraftRecoveryEnvironment::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.output_limit_recoveries, 3);
    assert_eq!(environment.prepared, 2);
    assert_eq!(environment.declined, 1);
    assert_eq!(environment.executed, 1);
}

#[test]
fn output_limited_draft_fragment_is_prepared_then_schema_checked_before_execution() {
    let call_id = MessageId::new();
    let raw = "{\"content\":\"complete UTF-8 prefix".to_owned();
    let mut adapter = ScriptedAdapter::new([
        ScriptedTurn::IncompleteDraft {
            call_id,
            arguments: raw.clone(),
        },
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = DraftRecoveryEnvironment::new();
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.output_limit_recoveries, 1);
    assert_eq!(report.tool_calls, 1);
    assert_eq!(environment.prepared, 1);
    assert_eq!(environment.executed, 1);
    assert_eq!(report.responses[0].incomplete_tool_calls.len(), 1);
    assert!(
        report.responses[0].incomplete_tool_calls[0]
            .arguments
            .is_empty()
    );
    assert_eq!(
        report.responses[0].incomplete_tool_calls[0].arguments_sha256,
        Sha256Digest::hash(raw.as_bytes())
    );
    assert!(report.transcript.iter().any(|message| {
        message.tool_calls.iter().any(|call| {
            call.call_id == call_id && call.arguments["content"] == "complete UTF-8 prefix"
        })
    }));
}

#[test]
fn invalid_prepared_recovery_is_observed_but_never_executed() {
    let mut adapter = ScriptedAdapter::new([
        ScriptedTurn::IncompleteDraft {
            call_id: MessageId::new(),
            arguments: "{\"content\":\"complete UTF-8 prefix".to_owned(),
        },
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = DraftRecoveryEnvironment::new();
    environment.prepared_content = "x".repeat(4_097);
    let report =
        qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);

    assert_eq!(environment.prepared, 1);
    assert_eq!(environment.executed, 0);
    assert_eq!(report.tool_calls, 1);
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::VerifierNotPassed {
            status: CodingVerifierStatus::NotRun
        })
    ));
    assert!(report.transcript.iter().any(|message| {
        matches!(
            message.content.as_slice(),
            [ContentPart::ToolResult { result, .. }]
                if result["error_code"] == "invalid_tool_arguments"
        )
    }));
}

#[test]
#[ignore = "explicit 10,000-run dynamic coding-loop stress"]
fn ten_thousand_dynamic_coding_runs_preserve_linkage() {
    for _ in 0..10_000 {
        let mut adapter = ScriptedAdapter::new([
            call(
                "repository_replace",
                json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
            ),
            call("repository_test", json!({})),
            ScriptedTurn::Final("DONE"),
        ]);
        let mut environment = FixtureEnvironment::new();
        environment.progress_behavior = ProgressBehavior::Normal;
        let report =
            qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);
        assert!(report.passed());
        assert_eq!(report.tool_calls, 2);
        assert_eq!(report.progress_updates.len(), 2);
        assert_eq!(report.verifier_status, CodingVerifierStatus::Passed);
    }
}

#[test]
#[ignore = "explicit 10,000-run unrecoverable-observation termination stress"]
fn ten_thousand_unrecoverable_results_stop_after_one_evidence_link() {
    for _ in 0..10_000 {
        let mut adapter = ScriptedAdapter::new([
            call("repository_read", json!({"path": "src/value.c"})),
            call("repository_read", json!({"path": "src/value.c"})),
        ]);
        let mut environment = FixtureEnvironment::new();
        environment.result_behavior = ResultBehavior::Unrecoverable;
        let report =
            qualify_coding_environment(&mut adapter, &mut environment, &scenario(), &mut || false);
        assert!(matches!(
            report.failure,
            Some(CodingQualificationFailure::UnrecoverableToolResult { .. })
        ));
        assert_eq!(report.model_turns, 1);
        assert_eq!(report.tool_calls, 1);
        assert_eq!(environment.calls, 1);
        assert_eq!(adapter.requests.len(), 1);
        assert!(matches!(
            report.transcript.last().map(|message| message.content.as_slice()),
            Some([ContentPart::ToolResult { result, .. }])
                if result["status"] == "failed" && result["recoverable"] == false
        ));
    }
}
