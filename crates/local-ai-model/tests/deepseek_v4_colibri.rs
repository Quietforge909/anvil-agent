#![cfg(unix)]

use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, InferenceMode, Locality, MessageId, ModelAdapter,
    ModelIdentity, ModelMessage, ModelRequest, ModelRole, ReasoningEffort, SamplingParameters,
    SamplingParametersError, SessionId, Sha256Digest, ToolDefinition,
};
use local_ai_model::{
    AdapterLimits, COLIBRI_RUNTIME, COLIBRI_RUNTIME_REVISION, DEEPSEEK_V4_MODEL,
    DEEPSEEK_V4_MODEL_REVISION, DeepSeekRequestError, DeepSeekV4ColibriAdapter,
    DeepSeekV4ColibriConfig, DeepSeekV4ColibriError, LaunchSpec,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

fn identity() -> ModelIdentity {
    ModelIdentity {
        model: DEEPSEEK_V4_MODEL.to_owned(),
        model_revision: DEEPSEEK_V4_MODEL_REVISION.to_owned(),
        artifact_sha256: Sha256Digest::hash(b"fixture artifact, not a model checkpoint"),
        quantization: "fixture-only".to_owned(),
        runtime: COLIBRI_RUNTIME.to_owned(),
        runtime_revision: COLIBRI_RUNTIME_REVISION.to_owned(),
        hardware_profile: "deterministic-test-host".to_owned(),
        inference_mode: InferenceMode::ExpertStreamed,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    }
}

fn fixture(mode: &str) -> (LaunchSpec, AdapterLimits) {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-colibri.sh");
    let mut environment = BTreeMap::new();
    environment.insert(OsString::from("FAKE_MODE"), OsString::from(mode));
    environment.insert(OsString::from("LC_ALL"), OsString::from("C"));
    (
        LaunchSpec {
            program: PathBuf::from("/bin/bash"),
            arguments: vec![script.into_os_string()],
            environment,
            clear_environment: true,
            current_directory: None,
        },
        AdapterLimits {
            startup_timeout: Duration::from_millis(250),
            request_timeout: Duration::from_millis(250),
            cancel_grace: Duration::from_millis(100),
            shutdown_grace: Duration::from_millis(100),
            ..AdapterLimits::default()
        },
    )
}

fn request(context_budget_tokens: u32, max_output_tokens: u32) -> ModelRequest {
    ModelRequest {
        request_id: MessageId::new(),
        session_id: SessionId::new(),
        messages: vec![ModelMessage {
            role: ModelRole::User,
            content: vec![ContentPart::Text("Inspect src/lib.rs".to_owned())],
            reasoning_content: None,
            tool_calls: Vec::new(),
        }],
        tools: vec![ToolDefinition {
            name: "file_read".to_owned(),
            description: "Read a project file".to_owned(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
                "additionalProperties": false
            }),
        }],
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        sampling: SamplingParameters::greedy(),
        summary_reserve_tokens: 0,
        max_output_tokens,
        context_budget_tokens,
    }
}

fn adapter(mode: &str) -> DeepSeekV4ColibriAdapter {
    let (spec, limits) = fixture(mode);
    DeepSeekV4ColibriAdapter::spawn(
        &spec,
        limits,
        identity(),
        DeepSeekV4ColibriConfig::default(),
    )
    .expect("fixture adapter starts")
}

#[test]
fn typed_request_runs_through_process_and_returns_validated_tool_call() {
    let request = request(16_384, 512);
    let mut adapter = adapter("deepseek_tool");
    let mut cancelled = || false;
    let inference = adapter
        .infer_detailed(&request, &mut cancelled)
        .expect("end-to-end fixture inference passes");
    assert_eq!(inference.response.request_id, request.request_id);
    assert_eq!(inference.response.model, identity());
    assert_eq!(inference.response.finish_reason, FinishReason::ToolCalls);
    assert_eq!(inference.response.usage.input_tokens, 12);
    assert_eq!(inference.response.usage.output_tokens, 4);
    assert_eq!(inference.response.message.tool_calls.len(), 1);
    assert_eq!(
        inference.response.message.tool_calls[0].arguments,
        serde_json::json!({"path": "src/lib.rs"})
    );
    assert_eq!(inference.telemetry.prefix_reused_tokens, Some(0));
    assert_eq!(adapter.last_telemetry(), Some(&inference.telemetry));
    assert!(adapter.is_running().expect("runtime remains alive"));
    let shutdown = adapter.stop_with_receipt();
    assert!(shutdown.launch_child_graceful());
    assert_eq!(shutdown.exit_code, Some(0));
}

#[test]
fn pinned_runtime_stripped_eos_is_restored_before_strict_parsing() {
    let request = request(16_384, 512);
    let mut adapter = adapter("deepseek_tool_stripped_eos");
    let mut cancelled = || false;
    let inference = adapter
        .infer_detailed(&request, &mut cancelled)
        .expect("runtime-framed completion passes strict parsing");
    assert_eq!(inference.response.finish_reason, FinishReason::ToolCalls);
    assert_eq!(inference.response.message.tool_calls.len(), 1);
    assert_eq!(
        inference.response.message.tool_calls[0].arguments,
        serde_json::json!({"path": "src/lib.rs"})
    );
}

#[test]
fn max_effort_reaches_the_native_prompt_under_supported_greedy_sampling() {
    let mut request = request(16_384, 512);
    request.reasoning_effort = ReasoningEffort::Max;
    request.sampling = SamplingParameters::greedy();
    let mut adapter = adapter("deepseek_max_effort");
    let mut not_cancelled = || false;
    let inference = adapter
        .infer_detailed(&request, &mut not_cancelled)
        .expect("max reasoning profile reaches Colibri");
    assert_eq!(inference.response.finish_reason, FinishReason::ToolCalls);
}

#[test]
fn non_greedy_sampling_is_rejected_instead_of_silently_ignored() {
    let mut request = request(16_384, 512);
    request.sampling = SamplingParameters {
        temperature_milli: 1_000,
        top_p_milli: 950,
    };
    let mut adapter = adapter("deepseek_tool");
    let mut not_cancelled = || false;
    assert!(matches!(
        adapter.infer_detailed(&request, &mut not_cancelled),
        Err(DeepSeekV4ColibriError::UnsupportedSampling)
    ));
    assert!(adapter.is_running().expect("runtime remains alive"));
}

#[test]
fn model_adapter_trait_preserves_typed_response() {
    let request = request(16_384, 512);
    let mut adapter = adapter("deepseek_tool");
    assert_eq!(adapter.identity(), &identity());
    let mut cancelled = || false;
    let response = adapter
        .infer(&request, &mut cancelled)
        .expect("trait inference passes");
    assert_eq!(response.finish_reason, FinishReason::ToolCalls);
}

#[test]
fn invalid_generated_arguments_fail_without_poisoning_runtime() {
    let request = request(16_384, 512);
    let mut adapter = adapter("deepseek_invalid_tool");
    let mut cancelled = || false;
    assert!(matches!(
        adapter.infer_detailed(&request, &mut cancelled),
        Err(DeepSeekV4ColibriError::Request(
            DeepSeekRequestError::InvalidToolArguments { .. }
        ))
    ));
    assert!(adapter.last_telemetry().is_none());
    assert!(adapter.is_running().expect("runtime remains alive"));
}

#[test]
fn length_limit_and_clean_cancellation_have_explicit_finish_reasons() {
    let request = request(16_384, 7);
    let mut length_adapter = adapter("deepseek_length");
    let mut not_cancelled = || false;
    let limited = length_adapter
        .infer_detailed(&request, &mut not_cancelled)
        .expect("length-limited fixture passes");
    assert_eq!(limited.response.finish_reason, FinishReason::OutputLimit);
    assert_eq!(limited.response.usage.output_tokens, 7);

    let mut limited_tool_adapter = adapter("deepseek_length_tool");
    let limited_tool = limited_tool_adapter
        .infer_detailed(&request, &mut not_cancelled)
        .expect("complete but length-limited tool syntax remains non-actionable");
    assert_eq!(
        limited_tool.response.finish_reason,
        FinishReason::OutputLimit
    );
    assert!(limited_tool.response.message.tool_calls.is_empty());

    let mut cancel_adapter = adapter("cancellable");
    let mut cancelled = || true;
    let cancelled_response = cancel_adapter
        .infer_detailed(&request, &mut cancelled)
        .expect("clean cancellation settles");
    assert_eq!(
        cancelled_response.response.finish_reason,
        FinishReason::Cancelled
    );
    assert_eq!(cancelled_response.response.usage.output_tokens, 0);
    assert!(cancelled_response.response.message.tool_calls.is_empty());
}

#[test]
fn inconsistent_statistics_and_context_budget_fail_closed() {
    let mut mismatch_adapter = adapter("stats_mismatch");
    let mut not_cancelled = || false;
    assert!(matches!(
        mismatch_adapter.infer_detailed(&request(16_384, 512), &mut not_cancelled),
        Err(DeepSeekV4ColibriError::InvalidStatistics(
            "ACCEPT and DONE prompt-token counts differ"
        ))
    ));

    let mut budget_adapter = adapter("deepseek_tool");
    assert!(matches!(
        budget_adapter.infer_detailed(&request(11, 512), &mut not_cancelled),
        Err(DeepSeekV4ColibriError::InvalidStatistics(
            "accepted prompt exceeds request context budget"
        ))
    ));
}

#[test]
fn incompatible_identity_and_zero_request_limits_fail_before_inference() {
    let (spec, limits) = fixture("deepseek_tool");
    let mut invalid_identity = identity();
    invalid_identity.egress_policy = EgressPolicy::OwnerAuthorizedSession;
    assert!(matches!(
        DeepSeekV4ColibriAdapter::spawn(
            &spec,
            limits,
            invalid_identity,
            DeepSeekV4ColibriConfig::default()
        ),
        Err(DeepSeekV4ColibriError::IdentityContract(
            "runtime must declare offline egress policy"
        ))
    ));

    let mut adapter = adapter("deepseek_tool");
    let mut zero = request(0, 0);
    let mut not_cancelled = || false;
    assert!(matches!(
        adapter.infer_detailed(&zero, &mut not_cancelled),
        Err(DeepSeekV4ColibriError::InvalidRequest(
            "max_output_tokens must be nonzero"
        ))
    ));
    zero.max_output_tokens = 1;
    assert!(matches!(
        adapter.infer_detailed(&zero, &mut not_cancelled),
        Err(DeepSeekV4ColibriError::InvalidRequest(
            "context_budget_tokens must be nonzero"
        ))
    ));

    let mut invalid_sampling = request(16_384, 512);
    invalid_sampling.sampling.top_p_milli = 0;
    assert!(matches!(
        adapter.infer_detailed(&invalid_sampling, &mut not_cancelled),
        Err(DeepSeekV4ColibriError::Sampling(
            SamplingParametersError::TopPOutOfRange
        ))
    ));
}

#[test]
#[ignore = "explicit 10,000-turn typed DeepSeek-to-Colibri adapter stress"]
fn ten_thousand_typed_adapter_turns_stress() {
    let mut request = request(16_384, 512);
    let mut adapter = adapter("deepseek_tool");
    let mut not_cancelled = || false;
    for turn in 0..10_000 {
        request.request_id = MessageId::new();
        let inference = adapter
            .infer_detailed(&request, &mut not_cancelled)
            .unwrap_or_else(|error| panic!("turn {turn} failed: {error}"));
        assert_eq!(inference.response.finish_reason, FinishReason::ToolCalls);
        assert_eq!(inference.response.usage.input_tokens, 12);
        assert_eq!(inference.response.usage.output_tokens, 4);
        assert_eq!(inference.response.message.tool_calls.len(), 1);
        assert_eq!(
            inference.response.message.tool_calls[0].arguments,
            serde_json::json!({"path": "src/lib.rs"})
        );
    }
    assert!(adapter.is_running().expect("runtime remains alive"));
}
