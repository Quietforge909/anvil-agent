#![cfg(target_os = "linux")]

use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, InferenceMode, Locality, MessageId, ModelIdentity,
    ModelMessage, ModelRequest, ModelRole, ReasoningEffort, SamplingParameters, SessionId,
    Sha256Digest, ToolDefinition,
};
use local_ai_isolation::{
    CGROUP_SCOPE_POLICY_VERSION, CgroupScopePolicy, EnvironmentVariable, LandlockAbi,
    SandboxPolicy, SeccompProfile, systemd_scope_command, verify_process_cgroup,
    verify_process_execution,
};
use local_ai_model::{
    AdapterLimits, COLIBRI_RUNTIME, COLIBRI_RUNTIME_REVISION, DEEPSEEK_V4_MODEL,
    DEEPSEEK_V4_MODEL_REVISION, DeepSeekV4ColibriAdapter, DeepSeekV4ColibriConfig, LaunchSpec,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

#[test]
fn typed_colibri_turn_runs_through_landlock_exec_helper() {
    let (_temporary, launch, _policy) = sandbox_launch();
    run_typed_turn(&launch, None, None);
}

#[test]
#[ignore = "explicit host systemd cgroup plus Landlock plus typed Colibri composition"]
fn typed_colibri_turn_runs_through_cgroup_and_landlock_layers() {
    let (_temporary, sandbox, execution_policy) = sandbox_launch();
    let policy = CgroupScopePolicy {
        version: CGROUP_SCOPE_POLICY_VERSION,
        unit_name: format!("local-ai-colibri-test-{}.scope", std::process::id()),
        memory_high_bytes: 192 * 1024 * 1024,
        memory_max_bytes: 256 * 1024 * 1024,
        memory_swap_max_bytes: 0,
        tasks_max: 32,
        cpu_weight: None,
    };
    let scoped = systemd_scope_command(
        PathBuf::from("/usr/bin/systemd-run").as_path(),
        &policy,
        &sandbox.program,
        &sandbox.arguments,
    )
    .expect("compose cgroup scope");
    let launch = LaunchSpec {
        program: scoped.program,
        arguments: scoped.arguments,
        environment: BTreeMap::from([
            (
                OsString::from("DBUS_SESSION_BUS_ADDRESS"),
                std::env::var_os("DBUS_SESSION_BUS_ADDRESS").expect("user D-Bus address"),
            ),
            (
                OsString::from("XDG_RUNTIME_DIR"),
                std::env::var_os("XDG_RUNTIME_DIR").expect("XDG runtime directory"),
            ),
        ]),
        clear_environment: true,
        current_directory: None,
    };
    run_typed_turn(&launch, Some(&policy), Some(&execution_policy));
}

fn sandbox_launch() -> (tempfile::TempDir, LaunchSpec, SandboxPolicy) {
    let temporary = tempfile::tempdir().expect("temporary root");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../local-ai-model/tests/fixtures/fake-colibri.sh")
        .canonicalize()
        .expect("canonical fixture path");
    let policy_path = temporary.path().join("policy.json");
    let policy = SandboxPolicy {
        version: 1,
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        read_only: vec![PathBuf::from("/")],
        read_write: Vec::new(),
        device_ioctl: Vec::new(),
        device_read_write: Vec::new(),
        program: PathBuf::from("/usr/bin/bash"),
        arguments: vec![fixture.to_string_lossy().into_owned()],
        environment: vec![
            EnvironmentVariable {
                name: "FAKE_MODE".to_owned(),
                value: "deepseek_tool".to_owned(),
            },
            EnvironmentVariable {
                name: "LC_ALL".to_owned(),
                value: "C".to_owned(),
            },
        ],
        current_directory: PathBuf::from("/"),
    };
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&policy).expect("serialize policy"),
    )
    .expect("write policy");

    let launch = LaunchSpec {
        program: PathBuf::from(env!("CARGO_BIN_EXE_local-ai-sandbox")),
        arguments: vec![OsString::from("exec"), policy_path.into_os_string()],
        environment: BTreeMap::new(),
        clear_environment: true,
        current_directory: None,
    };
    (temporary, launch, policy)
}

fn run_typed_turn(
    launch: &LaunchSpec,
    cgroup_policy: Option<&CgroupScopePolicy>,
    execution_policy: Option<&SandboxPolicy>,
) {
    let limits = AdapterLimits {
        startup_timeout: Duration::from_millis(500),
        request_timeout: Duration::from_millis(500),
        cancel_grace: Duration::from_millis(100),
        shutdown_grace: Duration::from_millis(100),
        ..AdapterLimits::default()
    };
    let mut adapter = DeepSeekV4ColibriAdapter::spawn(
        launch,
        limits,
        identity(),
        DeepSeekV4ColibriConfig::default(),
    )
    .expect("sandboxed fixture starts");
    if let Some(policy) = cgroup_policy {
        let receipt =
            verify_process_cgroup(policy, adapter.process_id()).expect("effective cgroup receipt");
        assert_eq!(receipt.memory_max_bytes, policy.memory_max_bytes);
        assert_eq!(receipt.tasks_max, policy.tasks_max);
        assert!(receipt.memory_current_bytes > 0);
        assert!(receipt.memory_peak_bytes >= receipt.memory_current_bytes);
        assert!(receipt.tasks_current > 0);
        assert!(receipt.tasks_peak >= receipt.tasks_current);
        let execution = verify_process_execution(
            execution_policy.expect("execution policy"),
            adapter.process_id(),
            receipt.process_start_time_ticks,
        )
        .expect("effective process execution receipt");
        assert_eq!(
            execution.executable_path,
            execution_policy.expect("execution policy").program
        );
    }
    let request = request();
    let mut not_cancelled = || false;
    let inference = adapter
        .infer_detailed(&request, &mut not_cancelled)
        .expect("sandboxed typed inference passes");
    assert_eq!(inference.response.finish_reason, FinishReason::ToolCalls);
    assert_eq!(inference.response.usage.input_tokens, 12);
    assert_eq!(inference.response.usage.output_tokens, 4);
    assert_eq!(inference.response.message.tool_calls.len(), 1);
    assert_eq!(
        inference.response.message.tool_calls[0].arguments,
        serde_json::json!({"path": "src/lib.rs"})
    );
    let shutdown = adapter.stop_with_receipt();
    assert!(shutdown.launch_child_graceful());
    assert!(!shutdown.forced_termination());
    assert!(shutdown.exit_status_observed());
    assert_eq!(shutdown.exit_code, Some(0));
    assert_eq!(shutdown.exit_signal, None);
}

fn identity() -> ModelIdentity {
    ModelIdentity {
        model: DEEPSEEK_V4_MODEL.to_owned(),
        model_revision: DEEPSEEK_V4_MODEL_REVISION.to_owned(),
        artifact_sha256: Sha256Digest::hash(b"isolated deterministic fixture"),
        quantization: "fixture-only".to_owned(),
        runtime: COLIBRI_RUNTIME.to_owned(),
        runtime_revision: COLIBRI_RUNTIME_REVISION.to_owned(),
        hardware_profile: "development-host-landlock-v4".to_owned(),
        inference_mode: InferenceMode::ExpertStreamed,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    }
}

fn request() -> ModelRequest {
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
        max_output_tokens: 512,
        context_budget_tokens: 16_384,
    }
}
