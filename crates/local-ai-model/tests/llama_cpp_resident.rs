#![cfg(unix)]

use local_ai_core::{
    ContentPart, EgressPolicy, InferenceMode, Locality, MessageId, ModelAdapter, ModelIdentity,
    ModelMessage, ModelRequest, ModelRole, ReasoningEffort, SamplingParameters, SessionId,
    Sha256Digest,
};
use local_ai_model::{
    LaunchSpec, LlamaCppReasoningFormat, LlamaCppReasoningSupport, LlamaCppResidentError,
    LlamaCppResidentRuntime, LlamaCppServerProfile, LlamaCppSocketCleanup,
    LlamaCppSupervisorLimits, ToolSchemaLimits, UnixSseLimits,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;

fn private_directory() -> TempDir {
    let temp = TempDir::new().expect("temporary private runtime directory");
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))
        .expect("private directory permissions");
    temp
}

fn launch(mode: &str, socket: &Path) -> LaunchSpec {
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-llama-server.py");
    let mut environment = BTreeMap::new();
    environment.insert(OsString::from("FAKE_LLAMA_MODE"), OsString::from(mode));
    environment.insert(
        OsString::from("FAKE_LLAMA_SOCKET"),
        socket.as_os_str().to_owned(),
    );
    environment.insert(OsString::from("LC_ALL"), OsString::from("C"));
    environment.insert(OsString::from("PYTHONUNBUFFERED"), OsString::from("1"));
    LaunchSpec {
        program: PathBuf::from("/usr/bin/python3"),
        arguments: vec![script.into_os_string()],
        environment,
        clear_environment: true,
        current_directory: Some(PathBuf::from("/usr")),
    }
}

fn profile(socket: PathBuf) -> LlamaCppServerProfile {
    LlamaCppServerProfile {
        wire_protocol: local_ai_model::LlamaCppWireProtocol::LlamaCpp,
        bearer_token_file: None,
        identity: ModelIdentity {
            model: "fixture/resident".to_owned(),
            model_revision: "fixture-revision".to_owned(),
            artifact_sha256: Sha256Digest::hash(b"fixture-resident-model"),
            quantization: "fixture-quantization".to_owned(),
            runtime: "fixture llama.cpp".to_owned(),
            runtime_revision: "fixture-runtime-revision".to_owned(),
            hardware_profile: "fixture-host".to_owned(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        },
        socket_path: socket,
        model_alias: "fixture-model".to_owned(),
        expected_system_fingerprint: "b1-fixture".to_owned(),
        context_size: 4096,
        request_timeout: Duration::from_secs(1),
        control_timeout: Duration::from_millis(200),
        cancellation_settle_timeout: Duration::from_millis(300),
        poll_interval: Duration::from_millis(10),
        transport_limits: UnixSseLimits::default(),
        tool_schema_limits: ToolSchemaLimits::default(),
        max_output_bytes: 1024 * 1024,
        max_reasoning_bytes: 1024 * 1024,
        max_tool_calls: 32,
        tools_enabled: false,
        tool_choice: local_ai_model::LlamaCppToolChoice::Auto,
        parallel_tool_calls: false,
        reasoning_support: LlamaCppReasoningSupport::Disabled,
        reasoning_budget_support: local_ai_model::LlamaCppReasoningBudgetSupport::Disabled,
        reasoning_format: LlamaCppReasoningFormat::None,
        chat_template_boolean_options: BTreeMap::new(),
    }
}

fn limits() -> LlamaCppSupervisorLimits {
    LlamaCppSupervisorLimits {
        startup_timeout: Duration::from_secs(2),
        health_request_timeout: Duration::from_millis(200),
        poll_interval: Duration::from_millis(10),
        shutdown_grace: Duration::from_millis(500),
        max_stdout_bytes: 4096,
        max_stderr_bytes: 4096,
    }
}

fn request() -> ModelRequest {
    ModelRequest {
        request_id: MessageId::new(),
        session_id: SessionId::new(),
        messages: vec![ModelMessage {
            role: ModelRole::User,
            content: vec![ContentPart::Text("fixture request".to_owned())],
            reasoning_content: None,
            tool_calls: Vec::new(),
        }],
        tools: Vec::new(),
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        sampling: SamplingParameters::greedy(),
        summary_reserve_tokens: 0,
        max_output_tokens: 16,
        context_budget_tokens: 4096,
    }
}

#[test]
fn vllm_resident_startup_and_restart_bind_the_served_model_without_json_health() {
    let temp=private_directory();let socket=temp.path().join("inference.sock");
    let mut p=profile(socket.clone());
    p.wire_protocol=local_ai_model::LlamaCppWireProtocol::VllmOpenAiV1;
    let mut runtime=LlamaCppResidentRuntime::spawn(launch("vllm_ready",&socket),p,limits()).unwrap();
    assert!(runtime.is_admitting_inference());
    assert!(runtime.stop().unwrap().launch_child_graceful());
    runtime.restart().unwrap();
    assert!(runtime.is_admitting_inference());
    assert!(runtime.stop().unwrap().launch_child_graceful());
    assert!(!socket.exists());
}

#[test]
fn owner_inactive_tool_recovery_survives_resident_restart_without_advertising_the_tool() {
    use local_ai_core::{ToolCallProposal,ToolDefinition,ContentPart};
    use serde_json::json;
    let temp=private_directory();let socket=temp.path().join("inference.sock");
    let mut p=profile(socket.clone());p.wire_protocol=local_ai_model::LlamaCppWireProtocol::VllmOpenAiV1;p.tools_enabled=true;
    let mut runtime=LlamaCppResidentRuntime::spawn(launch("vllm_history_tool",&socket),p,limits()).unwrap();
    let mut req=request();let call_id=MessageId::new();
    req.tools=vec![ToolDefinition {name:"file.read".into(),description:"Current schema".into(),input_schema:json!({"type":"object"})}];
    req.messages.push(ModelMessage {role:ModelRole::Assistant,content:vec![],reasoning_content:None,
        tool_calls:vec![ToolCallProposal {call_id,name:"process.run".into(),arguments:json!({})}]});
    req.messages.push(ModelMessage {role:ModelRole::Tool,content:vec![ContentPart::ToolResult {call_id,result:json!({"status":"passed"})}],reasoning_content:None,tool_calls:vec![]});
    req.historical_tool_names=vec!["process.run".into()];
    assert!(runtime.infer(&req,&mut ||false).is_err());assert!(runtime.is_admitting_inference());
    runtime.enable_historical_tool_recovery();
    assert_eq!(runtime.infer(&req,&mut ||false).unwrap().message.tool_calls[0].name,"process.run");
    let _=runtime.stop();runtime.restart().unwrap();
    assert_eq!(runtime.infer(&req,&mut ||false).unwrap().message.tool_calls[0].name,"process.run");
    assert_eq!(req.tools.len(),1);assert_eq!(req.tools[0].name,"file.read");let _=runtime.stop();
}

#[test]
fn vllm_resident_rejects_a_ready_catalog_for_a_different_model_and_cleans_up() {
    let temp=private_directory();let socket=temp.path().join("inference.sock");
    let mut p=profile(socket.clone());
    p.wire_protocol=local_ai_model::LlamaCppWireProtocol::VllmOpenAiV1;
    p.model_alias="different-model".into();
    assert!(LlamaCppResidentRuntime::spawn(launch("vllm_ready",&socket),p,limits()).is_err());
    assert!(!socket.exists());
}

#[test]
fn unknown_owner_proposal_recovery_survives_restart_without_history_or_tool_authority() {
    use local_ai_core::ToolDefinition;
    use serde_json::json;
    let temp=private_directory();let socket=temp.path().join("inference.sock");
    let mut p=profile(socket.clone());p.wire_protocol=local_ai_model::LlamaCppWireProtocol::VllmOpenAiV1;p.tools_enabled=true;
    let mut runtime=LlamaCppResidentRuntime::spawn(launch("vllm_history_tool",&socket),p,limits()).unwrap();
    let mut req=request();
    req.tools=vec![ToolDefinition {name:"file.read".into(),description:"Current schema".into(),input_schema:json!({"type":"object"})}];
    assert!(req.historical_tool_names.is_empty());
    assert!(runtime.infer(&req,&mut ||false).is_err());
    runtime.enable_owner_tool_proposal_recovery();
    assert_eq!(runtime.infer(&req,&mut ||false).unwrap().message.tool_calls[0].name,"process.run");
    let _=runtime.stop();runtime.restart().unwrap();
    assert_eq!(runtime.infer(&req,&mut ||false).unwrap().message.tool_calls[0].name,"process.run");
    assert!(req.historical_tool_names.is_empty());assert_eq!(req.tools[0].name,"file.read");let _=runtime.stop();
}

#[test]
fn cleanup_failure_quarantines_without_replay_and_requires_explicit_restart() {
    let temp = private_directory();
    let socket = temp.path().join("inference.sock");
    let mut runtime = LlamaCppResidentRuntime::spawn(
        launch("stuck_inference", &socket),
        profile(socket.clone()),
        limits(),
    )
    .expect("resident startup");
    let first_pid = runtime.process_id().expect("first process id");

    let error = runtime
        .infer(&request(), &mut || true)
        .expect_err("non-settling cancelled slot must poison cleanup proof");
    let LlamaCppResidentError::Quarantined(receipt) = error else {
        panic!("unexpected resident error: {error:?}");
    };
    assert!(
        receipt.inference_error.contains("cancelled"),
        "inference error: {}",
        receipt.inference_error
    );
    assert!(
        receipt.cleanup_error.contains("did not settle"),
        "cleanup error: {}",
        receipt.cleanup_error
    );
    assert!(receipt.shutdown.launch_child_graceful());
    assert_eq!(
        receipt.stdout.retained_bytes,
        runtime
            .last_quarantine_stdout()
            .expect("retained quarantine stdout")
            .bytes
            .len()
    );
    assert_eq!(
        receipt.stderr.retained_sha256,
        Sha256Digest::hash(
            &runtime
                .last_quarantine_stderr()
                .expect("retained quarantine stderr")
                .bytes
        )
    );
    assert_eq!(
        receipt.shutdown.socket_cleanup,
        LlamaCppSocketCleanup::Removed
    );
    assert!(!runtime.is_admitting_inference());
    assert!(runtime.process_id().is_none());
    assert!(!socket.exists());
    assert_eq!(runtime.last_quarantine(), Some(receipt.as_ref()));

    let stopped = runtime
        .infer(&request(), &mut || false)
        .expect_err("no automatic restart or request replay");
    assert!(matches!(stopped, LlamaCppResidentError::NotRunning));

    runtime.restart().expect("explicit clean restart");
    let second_pid = runtime.process_id().expect("second process id");
    assert_ne!(second_pid, first_pid);
    assert!(runtime.is_admitting_inference());
    let shutdown = runtime.stop().expect("explicit shutdown receipt");
    assert!(shutdown.launch_child_graceful());
    assert!(!socket.exists());
    assert!(runtime.stop().is_none());
}

#[test]
fn tool_format_error_keeps_clean_resident_for_a_fresh_corrected_request() {
    let temp = private_directory(); let socket = temp.path().join("inference.sock");
    let mut runtime = LlamaCppResidentRuntime::spawn(
        launch("format_then_valid", &socket), profile(socket.clone()), limits()).unwrap();
    let pid = runtime.process_id();
    let first = request();
    let error = runtime.infer(&first, &mut || false).unwrap_err();
    assert!(error.is_tool_format_rejection(), "{error:?}");
    assert!(runtime.last_quarantine().is_none());
    assert!(runtime.is_admitting_inference());
    assert_eq!(runtime.process_id(), pid);
    let next = request(); assert_ne!(first.request_id, next.request_id);
    let response = runtime.infer(&next, &mut || false).unwrap();
    assert_eq!(response.request_id, next.request_id);
    assert!(response.message.tool_calls.is_empty());
    assert_eq!(runtime.process_id(), pid);
    runtime.stop().unwrap();
}

#[test]
fn tool_format_error_with_unsettled_slot_still_requires_runtime_recovery() {
    let temp = private_directory(); let socket = temp.path().join("inference.sock");
    let mut runtime = LlamaCppResidentRuntime::spawn(
        launch("format_cleanup_stuck", &socket), profile(socket), limits()).unwrap();
    let error = runtime.infer(&request(), &mut || false).unwrap_err();
    assert!(!error.is_tool_format_rejection());
    assert!(matches!(error, LlamaCppResidentError::Quarantined(_)));
    assert!(!runtime.is_admitting_inference());
}

#[test]
fn transport_eof_after_dispatch_quarantines_even_when_slot_cleanup_succeeds() {
    let temp = private_directory();
    let socket = temp.path().join("inference.sock");
    let mut runtime = LlamaCppResidentRuntime::spawn(
        launch("eof_inference", &socket),
        profile(socket.clone()),
        limits(),
    )
    .expect("resident startup");

    let error = runtime
        .infer(&request(), &mut || false)
        .expect_err("an EOF response must require a replacement resident");
    let LlamaCppResidentError::Quarantined(receipt) = error else {
        panic!("unexpected resident error: {error:?}");
    };
    assert!(
        receipt
            .inference_error
            .contains("unexpected EOF while reading response headers"),
        "inference error: {}",
        receipt.inference_error
    );
    assert_eq!(
        receipt.cleanup_error,
        "session cleanup completed; transport integrity requires runtime replacement"
    );
    assert!(receipt.shutdown.launch_child_graceful());
    assert!(!runtime.is_admitting_inference());
    assert!(runtime.process_id().is_none());
    assert!(!socket.exists());
    assert_eq!(runtime.last_quarantine(), Some(receipt.as_ref()));

    runtime.restart().expect("explicit replacement resident");
    assert!(runtime.is_admitting_inference());
    assert!(
        runtime
            .stop()
            .expect("shutdown receipt")
            .launch_child_graceful()
    );
}
