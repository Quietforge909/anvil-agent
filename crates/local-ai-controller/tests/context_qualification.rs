use local_ai_controller::{
    CONTEXT_FIXTURE_VERSION, ContextProbeFailure, ContextProbeKind, ContextProbeSpec,
    ContextProbeVerdict, generate_context_fixture, qualify_context, ruler_context_scenario_v1,
};
use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, InferenceMode, Locality, MessageId, ModelAdapter,
    ModelIdentity, ModelMessage, ModelRequest, ModelResponse, ModelRole, Sha256Digest, TokenUsage,
    ToolCallProposal,
};
use serde_json::json;
use std::collections::VecDeque;
use std::io;

#[derive(Clone)]
struct ScriptedResponse {
    output: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    finish_reason: FinishReason,
    tool_call: bool,
    wrong_request: bool,
    wrong_model: bool,
    role: ModelRole,
}

impl ScriptedResponse {
    fn passing(output: String, input_tokens: u64) -> Self {
        Self {
            output: Some(output),
            input_tokens,
            output_tokens: 4,
            finish_reason: FinishReason::Stop,
            tool_call: false,
            wrong_request: false,
            wrong_model: false,
            role: ModelRole::Assistant,
        }
    }
}

enum ScriptedTurn {
    Response(ScriptedResponse),
    Fail,
}

struct ScriptedAdapter {
    identity: ModelIdentity,
    turns: VecDeque<ScriptedTurn>,
    requests: Vec<ModelRequest>,
}

impl ScriptedAdapter {
    fn new(turns: impl IntoIterator<Item = ScriptedTurn>) -> Self {
        Self {
            identity: identity(),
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
        let ScriptedTurn::Response(scripted) = turn else {
            return Err(io::Error::other("scripted adapter failure"));
        };
        let mut model = self.identity.clone();
        if scripted.wrong_model {
            "drifted".clone_into(&mut model.model_revision);
        }
        let content = scripted.output.into_iter().map(ContentPart::Text).collect();
        let tool_calls = if scripted.tool_call {
            vec![ToolCallProposal {
                call_id: MessageId::new(),
                name: "unexpected".to_owned(),
                arguments: json!({}),
            }]
        } else {
            Vec::new()
        };
        Ok(ModelResponse {
            request_id: if scripted.wrong_request {
                MessageId::new()
            } else {
                request.request_id
            },
            model,
            message: ModelMessage {
                role: scripted.role,
                content,
                reasoning_content: Some("retained fixture reasoning".to_owned()),
                tool_calls,
            },
            usage: TokenUsage {
                input_tokens: scripted.input_tokens,
                output_tokens: scripted.output_tokens,
            },
            finish_reason: scripted.finish_reason,
            incomplete_tool_calls: Vec::new(),
            retained_reasoning_sha256: None,
        })
    }
}

fn identity() -> ModelIdentity {
    ModelIdentity {
        model: "fixture/context".to_owned(),
        model_revision: "1".to_owned(),
        artifact_sha256: Sha256Digest::hash(b"context-model"),
        quantization: "fixture".to_owned(),
        runtime: "scripted".to_owned(),
        runtime_revision: "1".to_owned(),
        hardware_profile: "test".to_owned(),
        inference_mode: InferenceMode::Resident,
        locality: Locality::SameProcess,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    }
}

fn scenario() -> local_ai_controller::ContextQualificationScenario {
    ruler_context_scenario_v1(4_096, 64, 100)
}

fn passing_turns(
    scenario: &local_ai_controller::ContextQualificationScenario,
) -> Vec<ScriptedTurn> {
    scenario
        .probes
        .iter()
        .map(|spec| {
            let fixture = generate_context_fixture(spec).expect("valid fixture");
            ScriptedTurn::Response(ScriptedResponse::passing(fixture.expected_output, 500))
        })
        .collect()
}

#[test]
fn all_ruler_inspired_tasks_are_deterministic_and_positioned() {
    let scenario = scenario();
    assert_eq!(scenario.fixture_version, CONTEXT_FIXTURE_VERSION);
    assert_eq!(scenario.probes.len(), 6);
    for spec in &scenario.probes {
        let first = generate_context_fixture(spec).expect("generate fixture");
        let second = generate_context_fixture(spec).expect("regenerate fixture");
        assert_eq!(first, second);
        assert!(first.prompt_bytes > 1_500);
        assert!(first.user_prompt.starts_with("BEGIN DATA"));
        assert!(first.user_prompt.contains("\nEND DATA\nQUERY "));

        match spec.kind {
            ContextProbeKind::SingleNeedle { .. } | ContextProbeKind::VariableTracking { .. } => {
                assert_eq!(first.user_prompt.matches(&first.expected_output).count(), 1);
            }
            ContextProbeKind::MultiNeedle => {
                assert!(
                    first.expected_output.split('|').all(|value| first
                        .user_prompt
                        .matches(value)
                        .count()
                        == 1)
                );
            }
            ContextProbeKind::FrequencyAggregation => {
                assert_eq!(
                    first
                        .user_prompt
                        .lines()
                        .filter(|line| line.starts_with("COUNT "))
                        .count(),
                    64
                );
                let frequencies = [7, 5, 3];
                for (value, frequency) in first.expected_output.split('|').zip(frequencies) {
                    assert_eq!(first.user_prompt.matches(value).count(), frequency);
                }
            }
        }

        let mut changed = spec.clone();
        changed.seed ^= 1;
        let changed = generate_context_fixture(&changed).expect("changed fixture");
        assert_ne!(first.prompt_sha256, changed.prompt_sha256);
        assert_ne!(first.expected_output, changed.expected_output);
    }

    for (probe_id, expected_basis_points) in [
        ("single_early", 1_000),
        ("single_middle", 5_000),
        ("single_late", 9_000),
    ] {
        let spec = scenario
            .probes
            .iter()
            .find(|probe| probe.probe_id == probe_id)
            .expect("named probe");
        let fixture = generate_context_fixture(spec).expect("fixture");
        let record_line = fixture
            .user_prompt
            .lines()
            .position(|line| line.starts_with("NEEDLE TARGET-"))
            .expect("needle record")
            - 1;
        let observed_basis_points = record_line * 10_000 / 63;
        assert!(observed_basis_points.abs_diff(expected_basis_points) <= 10_000 / 63);
    }
}

#[test]
fn provider_neutral_context_suite_passes_and_preserves_exact_requests() {
    let scenario = scenario();
    let mut adapter = ScriptedAdapter::new(passing_turns(&scenario));
    let report = qualify_context(&mut adapter, &scenario, &mut || false);
    assert!(report.passed());
    assert_eq!(report.probes.len(), scenario.probes.len());
    assert!(
        report
            .probes
            .iter()
            .all(|probe| probe.verdict == ContextProbeVerdict::Passed)
    );
    assert_eq!(adapter.requests.len(), scenario.probes.len());
    let session_ids = adapter
        .requests
        .iter()
        .map(|request| request.session_id)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(session_ids.len(), scenario.probes.len());
    for request in &adapter.requests {
        assert!(request.tools.is_empty());
        assert_eq!(request.sampling.temperature_milli, 0);
        assert_eq!(request.context_budget_tokens, 4_096);
        assert_eq!(request.messages.len(), 2);
    }
}

#[test]
fn invalid_scenarios_fail_before_adapter_access() {
    let mut invalid = scenario();
    invalid.fixture_version = "unknown".to_owned();
    let mut adapter = ScriptedAdapter::new([]);
    let report = qualify_context(&mut adapter, &invalid, &mut || false);
    assert!(!report.passed());
    assert_eq!(
        report.invalid_scenario.as_deref(),
        Some("unsupported context fixture version")
    );
    assert!(adapter.requests.is_empty());

    let mut duplicate = scenario();
    duplicate.probes[1].probe_id = duplicate.probes[0].probe_id.clone();
    let report = qualify_context(&mut adapter, &duplicate, &mut || false);
    assert!(report.invalid_scenario.is_some());
    assert!(adapter.requests.is_empty());

    let mut oversized = scenario();
    oversized.max_prompt_bytes = 64;
    let report = qualify_context(&mut adapter, &oversized, &mut || false);
    assert!(report.invalid_scenario.is_some());
    assert!(adapter.requests.is_empty());
}

#[test]
fn quality_failures_are_retained_and_independent_probes_continue() {
    let scenario = scenario();
    let turns = scenario
        .probes
        .iter()
        .enumerate()
        .map(|(index, spec)| {
            let fixture = generate_context_fixture(spec).expect("fixture");
            let mut response = ScriptedResponse::passing(fixture.expected_output, 500);
            match index {
                0 => response.output = Some("wrong".to_owned()),
                1 => response.input_tokens = 99,
                2 => response.finish_reason = FinishReason::OutputLimit,
                3 => response.tool_call = true,
                4 => response.output = None,
                _ => {}
            }
            ScriptedTurn::Response(response)
        })
        .collect::<Vec<_>>();
    let mut adapter = ScriptedAdapter::new(turns);
    let report = qualify_context(&mut adapter, &scenario, &mut || false);
    assert!(!report.passed());
    assert_eq!(adapter.requests.len(), scenario.probes.len());
    assert!(matches!(
        report.probes[0].failure,
        Some(ContextProbeFailure::OutputMismatch)
    ));
    assert!(matches!(
        report.probes[1].failure,
        Some(ContextProbeFailure::InputBelowMinimum { .. })
    ));
    assert!(matches!(
        report.probes[2].failure,
        Some(ContextProbeFailure::OutputLimit)
    ));
    assert!(matches!(
        report.probes[3].failure,
        Some(ContextProbeFailure::ToolCallsReturned)
    ));
    assert!(matches!(
        report.probes[4].failure,
        Some(ContextProbeFailure::InvalidContentShape)
    ));
    assert_eq!(report.probes[5].verdict, ContextProbeVerdict::Passed);
}

#[test]
fn adapter_and_contract_failures_stop_without_retry() {
    let scenario = scenario();
    let mut adapter = ScriptedAdapter::new([ScriptedTurn::Fail]);
    let report = qualify_context(&mut adapter, &scenario, &mut || false);
    assert_eq!(adapter.requests.len(), 1);
    assert!(matches!(
        report.probes[0].failure,
        Some(ContextProbeFailure::Adapter { .. })
    ));
    assert!(
        report.probes[1..]
            .iter()
            .all(|probe| probe.verdict == ContextProbeVerdict::NotAttempted)
    );

    let first = generate_context_fixture(&scenario.probes[0]).expect("fixture");
    let mut drift = ScriptedResponse::passing(first.expected_output, 500);
    drift.wrong_model = true;
    let mut adapter = ScriptedAdapter::new([ScriptedTurn::Response(drift)]);
    let report = qualify_context(&mut adapter, &scenario, &mut || false);
    assert_eq!(adapter.requests.len(), 1);
    assert!(matches!(
        report.probes[0].failure,
        Some(ContextProbeFailure::ResponseModelMismatch)
    ));
    assert!(
        report.probes[1..]
            .iter()
            .all(|probe| probe.verdict == ContextProbeVerdict::NotAttempted)
    );
}

#[test]
fn cancellation_and_usage_overflow_are_explicit() {
    let scenario = scenario();
    let mut adapter = ScriptedAdapter::new([]);
    let report = qualify_context(&mut adapter, &scenario, &mut || true);
    assert!(adapter.requests.is_empty());
    assert!(matches!(
        report.probes[0].failure,
        Some(ContextProbeFailure::Cancelled)
    ));

    let first = generate_context_fixture(&scenario.probes[0]).expect("fixture");
    let response = ScriptedResponse::passing(first.expected_output, 4_095);
    let mut adapter = ScriptedAdapter::new([ScriptedTurn::Response(response)]);
    let report = qualify_context(&mut adapter, &scenario, &mut || false);
    assert!(matches!(
        report.probes[0].failure,
        Some(ContextProbeFailure::UsageExceedsBudget { .. })
    ));
}

#[test]
fn probe_validation_rejects_unsafe_shapes() {
    let base = ContextProbeSpec {
        probe_id: "valid_probe".to_owned(),
        seed: 1,
        kind: ContextProbeKind::SingleNeedle {
            position_basis_points: 5_000,
        },
        record_count: 32,
        minimum_input_tokens: 32,
        context_budget_tokens: 128,
        max_output_tokens: 32,
    };
    assert!(generate_context_fixture(&base).is_ok());
    for invalid in [
        ContextProbeSpec {
            probe_id: "../bad".to_owned(),
            ..base.clone()
        },
        ContextProbeSpec {
            record_count: 31,
            ..base.clone()
        },
        ContextProbeSpec {
            minimum_input_tokens: 97,
            ..base.clone()
        },
        ContextProbeSpec {
            kind: ContextProbeKind::SingleNeedle {
                position_basis_points: 10_001,
            },
            ..base.clone()
        },
        ContextProbeSpec {
            kind: ContextProbeKind::VariableTracking { hops: 1 },
            ..base
        },
    ] {
        assert!(generate_context_fixture(&invalid).is_err());
    }
}

#[test]
#[ignore = "explicit 10,000-run synthetic context qualification stress"]
fn ten_thousand_context_runs_preserve_bounds_and_identity() {
    let mut scenario = scenario();
    scenario.probes.truncate(1);
    let expected = generate_context_fixture(&scenario.probes[0])
        .expect("fixture")
        .expected_output;
    for _ in 0..10_000 {
        let mut adapter = ScriptedAdapter::new([ScriptedTurn::Response(
            ScriptedResponse::passing(expected.clone(), 500),
        )]);
        let report = qualify_context(&mut adapter, &scenario, &mut || false);
        assert!(report.passed());
        assert_eq!(adapter.requests.len(), 1);
        assert_eq!(report.model, adapter.identity);
    }
}
