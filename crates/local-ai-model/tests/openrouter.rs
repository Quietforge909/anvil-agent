use local_ai_core::{
    ContentPart, EgressPolicy, InferenceMode, Locality, MessageId, ModelAdapter, ModelIdentity,
    ModelMessage, ModelRequest, ModelRole, ReasoningEffort, SamplingParameters, SessionId,
    Sha256Digest, ToolCallConstraint, ToolDefinition,
};
use local_ai_model::{
    OPENROUTER_ADAPTER, OPENROUTER_CREDENTIAL_FIELD, OPENROUTER_OPERATION, OPENROUTER_PROVIDER,
    OpenRouterAdapter, OpenRouterAdapterError, OpenRouterCatalogAttestation,
    OpenRouterCatalogReasoning, OpenRouterContentScope, OpenRouterFailureDisposition,
    OpenRouterHttpResponse, OpenRouterPrivacyMode, OpenRouterProfile, OpenRouterReasoningProfile,
    OpenRouterTransport, OpenRouterTransportError, OpenRouterTransportLimits, ToolSchemaLimits,
    UreqOpenRouterTransport, attest_openrouter_catalogs, openrouter_request_sha256,
    openrouter_routing_profile_evidence, openrouter_routing_profile_sha256,
    remote_weight_artifact_unknown_sha256,
};
use local_ai_vault::{CredentialMaterial, CredentialVault, SecretValue, VaultMasterKey};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MODEL: &str = "nvidia/nemotron-3-super-120b-a12b:free";
const CANONICAL_MODEL: &str = "nvidia/nemotron-3-super-120b-a12b-20230311";
const PROVIDER: &str = "Nvidia";
const API_KEY: &[u8] = b"fixture-secret-never-log";

#[derive(Clone)]
struct FixtureTransport {
    shared: Arc<Mutex<FixtureState>>,
}

struct FixtureState {
    response: Option<Result<OpenRouterHttpResponse, OpenRouterTransportError>>,
    calls: usize,
    credential_matched: bool,
    request_body: Option<Value>,
}

impl FixtureTransport {
    fn responding(response: OpenRouterHttpResponse) -> Self {
        Self {
            shared: Arc::new(Mutex::new(FixtureState {
                response: Some(Ok(response)),
                calls: 0,
                credential_matched: false,
                request_body: None,
            })),
        }
    }

    fn failing(error: OpenRouterTransportError) -> Self {
        Self {
            shared: Arc::new(Mutex::new(FixtureState {
                response: Some(Err(error)),
                calls: 0,
                credential_matched: false,
                request_body: None,
            })),
        }
    }
}

impl OpenRouterTransport for FixtureTransport {
    fn post_chat_completion(
        &self,
        credential: &SecretValue,
        request_body: &[u8],
        limits: OpenRouterTransportLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<OpenRouterHttpResponse, OpenRouterTransportError> {
        assert!(!cancelled());
        assert!(request_body.len() <= limits.max_request_bytes);
        let parsed = serde_json::from_slice(request_body).expect("fixture request JSON");
        let mut state = self.shared.lock().expect("fixture transport state");
        state.calls += 1;
        state.credential_matched = credential.expose() == API_KEY;
        state.request_body = Some(parsed);
        state
            .response
            .take()
            .expect("one fixture response configured")
    }
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time after epoch")
            .as_millis(),
    )
    .expect("bounded test timestamp")
}

fn vault_with_handle(
    maximum_resolutions: u32,
) -> (
    tempfile::TempDir,
    CredentialVault,
    local_ai_core::CredentialHandleId,
) {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut vault = CredentialVault::create_with_key(
        directory.path().join("credentials.sqlite3"),
        VaultMasterKey::from_bytes([0x6A; 32]),
    )
    .expect("create vault");
    let material = CredentialMaterial::new(BTreeMap::from([(
        OPENROUTER_CREDENTIAL_FIELD.to_owned(),
        SecretValue::new(API_KEY.to_vec()).expect("secret"),
    )]))
    .expect("material");
    let timestamp = now_ms();
    let record = vault
        .put(
            "openrouter.ai",
            "hosted model inference",
            &material,
            timestamp,
        )
        .expect("store credential");
    let handle = vault
        .issue_handle(
            record.credential_id,
            OPENROUTER_ADAPTER,
            OPENROUTER_OPERATION,
            timestamp,
            timestamp + 60_000,
            maximum_resolutions,
        )
        .expect("issue exact handle");
    (directory, vault, handle.handle_id)
}

fn identity() -> ModelIdentity {
    ModelIdentity {
        model: MODEL.to_owned(),
        model_revision: CANONICAL_MODEL.to_owned(),
        artifact_sha256: remote_weight_artifact_unknown_sha256(),
        quantization: "remote-provider-managed-unknown".to_owned(),
        runtime: "openrouter".to_owned(),
        runtime_revision: "chat-completions-v1".to_owned(),
        hardware_profile: "remote:nvidia:unknown".to_owned(),
        inference_mode: InferenceMode::HostOffload,
        locality: Locality::Remote,
        egress_policy: EgressPolicy::OwnerAuthorizedSession,
        multimodal_enabled: false,
    }
}

fn profile(session_id: SessionId, privacy_mode: OpenRouterPrivacyMode) -> OpenRouterProfile {
    let catalog = OpenRouterCatalogAttestation {
        captured_at_ms: now_ms(),
        model_catalog_sha256: Sha256Digest::hash(b"fixture model catalog"),
        endpoint_catalog_sha256: Sha256Digest::hash(b"fixture endpoint catalog"),
        zdr_catalog_sha256: Sha256Digest::hash(b"fixture ZDR catalog"),
        model_id: MODEL.to_owned(),
        canonical_model: CANONICAL_MODEL.to_owned(),
        upstream_provider: PROVIDER.to_owned(),
        endpoint_name: format!("{PROVIDER} | {CANONICAL_MODEL}:free"),
        provider_tag: "nvidia".to_owned(),
        context_length: 262_144,
        max_completion_tokens: 235_929,
        quantization: "unknown".to_owned(),
        prompt_nano_usd_per_token: 0,
        completion_nano_usd_per_token: 0,
        supported_parameters: BTreeSet::from([
            "max_tokens".to_owned(),
            "reasoning".to_owned(),
            "response_format".to_owned(),
            "structured_outputs".to_owned(),
            "temperature".to_owned(),
            "tool_choice".to_owned(),
            "tools".to_owned(),
            "top_p".to_owned(),
        ]),
        reasoning: OpenRouterCatalogReasoning {
            supported_efforts: Some(BTreeSet::from(["low".to_owned(), "medium".to_owned()])),
            supports_token_budget: true,
            mandatory: false,
            default_enabled: false,
        },
        tool_choice_modes: BTreeSet::from(["function".to_owned(), "required".to_owned()]),
        zdr: privacy_mode == OpenRouterPrivacyMode::StrictZdr,
        status: 0,
    };
    OpenRouterProfile {
        identity: identity(),
        authorized_session_id: session_id,
        content_scope: match privacy_mode {
            OpenRouterPrivacyMode::StrictZdr => OpenRouterContentScope::OwnerAuthorizedPrivate,
            OpenRouterPrivacyMode::PublicSyntheticNonZdr => OpenRouterContentScope::PublicSynthetic,
        },
        privacy_mode,
        model_id: MODEL.to_owned(),
        accepted_response_models: BTreeSet::from([MODEL.to_owned(), CANONICAL_MODEL.to_owned()]),
        upstream_provider: PROVIDER.to_owned(),
        catalog,
        catalog_max_age: Duration::from_hours(1),
        context_size: 262_144,
        reasoning: OpenRouterReasoningProfile {
            low: Some("low".to_owned()),
            high: Some("medium".to_owned()),
            max: None,
            provider_default: None,
            supports_token_budget: true,
        },
        tools_enabled: true,
        structured_output_enabled: true,
        max_tools: 8,
        max_tool_calls: 8,
        max_output_bytes: 1024 * 1024,
        max_reasoning_bytes: 1024 * 1024,
        tool_schema_limits: ToolSchemaLimits::default(),
        transport_limits: OpenRouterTransportLimits {
            max_request_bytes: 2 * 1024 * 1024,
            max_response_bytes: 2 * 1024 * 1024,
            max_header_bytes: 64 * 1024,
            total_timeout: Duration::from_secs(90),
            connect_timeout: Duration::from_secs(10),
            response_timeout: Duration::from_mins(1),
            body_timeout: Duration::from_secs(20),
        },
        max_prompt_nano_usd_per_token: 0,
        max_completion_nano_usd_per_token: 0,
        max_request_nano_usd: 0,
        max_campaign_nano_usd: 0,
        authorized_public_request_sha256: BTreeSet::new(),
    }
}

#[test]
fn anonymous_catalogs_bind_exact_endpoint_capabilities_and_zdr_membership() {
    let model = serde_json::to_vec(&json!({
        "data": {
            "id": MODEL,
            "canonical_slug": CANONICAL_MODEL,
            "supported_parameters": [
                "max_tokens", "reasoning", "temperature", "top_p", "tools",
                "tool_choice", "structured_outputs", "response_format"
            ],
            "reasoning": {
                "supported_efforts": ["medium", "low"],
                "supports_max_tokens": true,
                "mandatory": false,
                "default_enabled": false
            }
        }
    }))
    .expect("model catalog");
    let endpoint = json!({
        "name": format!("{PROVIDER} | {CANONICAL_MODEL}:free"),
        "model_id": MODEL,
        "context_length": 262_144,
        "pricing": {"prompt": "0", "completion": "0"},
        "provider_name": PROVIDER,
        "tag": "nvidia",
        "quantization": "unknown",
        "max_completion_tokens": 235_929,
        "supported_parameters": [
            "max_tokens", "reasoning", "temperature", "top_p", "tools",
            "tool_choice", "structured_outputs", "response_format"
        ],
        "supports_tool_choice": {"required": true, "function": true},
        "status": 0
    });
    let endpoints = serde_json::to_vec(&json!({
        "data": {"id": MODEL, "endpoints": [endpoint.clone()]}
    }))
    .expect("endpoint catalog");
    let zdr = serde_json::to_vec(&json!({"data": [endpoint]})).expect("ZDR catalog");

    let attestation =
        attest_openrouter_catalogs(&model, &endpoints, &zdr, MODEL, PROVIDER, now_ms())
            .expect("catalog attestation");
    assert!(attestation.zdr);
    assert_eq!(attestation.model_id, MODEL);
    assert_eq!(attestation.canonical_model, CANONICAL_MODEL);
    assert_eq!(attestation.upstream_provider, PROVIDER);
    assert_eq!(attestation.context_length, 262_144);
    assert_eq!(attestation.max_completion_tokens, 235_929);
    assert_eq!(attestation.prompt_nano_usd_per_token, 0);
    assert!(attestation.reasoning.supported_efforts.is_some());
    assert!(!attestation.reasoning.mandatory);
    assert!(!attestation.reasoning.default_enabled);
    assert!(attestation.tool_choice_modes.contains("required"));
    assert!(attestation.tool_choice_modes.contains("function"));
    assert_eq!(attestation.model_catalog_sha256, Sha256Digest::hash(&model));
    assert_eq!(
        attestation.endpoint_catalog_sha256,
        Sha256Digest::hash(&endpoints)
    );
    assert_eq!(attestation.zdr_catalog_sha256, Sha256Digest::hash(&zdr));

    let provider_default_model = serde_json::to_vec(&json!({
        "data": {
            "id": MODEL,
            "canonical_slug": CANONICAL_MODEL,
            "supported_parameters": [
                "max_tokens", "reasoning", "temperature", "top_p", "tools",
                "tool_choice", "structured_outputs", "response_format"
            ],
            "reasoning": {"mandatory": false, "default_enabled": false}
        }
    }))
    .expect("provider-default model catalog");
    let provider_default = attest_openrouter_catalogs(
        &provider_default_model,
        &endpoints,
        &zdr,
        MODEL,
        PROVIDER,
        now_ms(),
    )
    .expect("provider-default attestation");
    assert!(provider_default.reasoning.supported_efforts.is_none());
    assert!(!provider_default.reasoning.supports_token_budget);
    assert!(!provider_default.reasoning.mandatory);
    assert!(!provider_default.reasoning.default_enabled);
}

#[test]
fn oversized_catalog_is_rejected_before_json_parsing() {
    let oversized = vec![b' '; 16 * 1024 * 1024 + 1];
    assert!(matches!(
        attest_openrouter_catalogs(&oversized, b"{}", b"{}", MODEL, PROVIDER, now_ms()),
        Err(OpenRouterAdapterError::CatalogTooLarge {
            catalog: "model",
            bytes: 16_777_217,
            maximum_bytes: 16_777_216,
        })
    ));
}

fn tool() -> ToolDefinition {
    ToolDefinition {
        name: "submit_result".to_owned(),
        description: "Submit the exact synthetic result.".to_owned(),
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"answer": {"type": "string"}},
            "required": ["answer"],
            "additionalProperties": false
        }),
    }
}

fn request(session_id: SessionId, user: &str) -> ModelRequest {
    ModelRequest {
        request_id: MessageId::new(),
        session_id,
        messages: vec![
            ModelMessage {
                role: ModelRole::System,
                content: vec![ContentPart::Text("Synthetic public test only.".to_owned())],
                reasoning_content: None,
                tool_calls: Vec::new(),
            },
            ModelMessage {
                role: ModelRole::User,
                content: vec![ContentPart::Text(user.to_owned())],
                reasoning_content: None,
                tool_calls: Vec::new(),
            },
        ],
        tools: vec![tool()],
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::High,
        max_reasoning_tokens: None,
        sampling: SamplingParameters::greedy(),
        summary_reserve_tokens: 0,
        max_output_tokens: 256,
        context_budget_tokens: 4_096,
    }
}

fn successful_response() -> OpenRouterHttpResponse {
    let body = serde_json::to_vec(&json!({
        "id": "gen-fixture-1",
        "model": MODEL,
        "provider": PROVIDER,
        "choices": [{
            "index": 0,
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": "",
                "reasoning": "The synthetic answer is ready.",
                "tool_calls": [{
                    "id": "call-provider-1",
                    "type": "function",
                    "function": {
                        "name": "submit_result",
                        "arguments": "{\"answer\":\"OK\"}"
                    }
                }]
            }
        }],
        "usage": {
            "prompt_tokens": 40,
            "completion_tokens": 12,
            "total_tokens": 52,
            "cost": 0,
            "is_byok": false,
            "prompt_tokens_details": {"cached_tokens": 0},
            "completion_tokens_details": {"reasoning_tokens": 5},
            "cost_details": {"upstream_inference_cost": 0}
        }
    }))
    .expect("fixture response");
    OpenRouterHttpResponse {
        status: 200,
        content_type: Some("application/json; charset=utf-8".to_owned()),
        content_length: Some(body.len().to_string()),
        header_bytes: 256,
        body,
    }
}

fn response_with_cost(cost: Value) -> OpenRouterHttpResponse {
    let mut response = successful_response();
    let mut body: Value = serde_json::from_slice(&response.body).expect("fixture body");
    body["usage"]["cost"] = cost;
    response.body = serde_json::to_vec(&body).expect("priced fixture body");
    response.content_length = Some(response.body.len().to_string());
    response
}

#[test]
fn public_free_request_is_exactly_authorized_routed_and_accounted() {
    let session_id = SessionId::new();
    let request = request(session_id, "Return OK through the declared tool.");
    let mut profile = profile(session_id, OpenRouterPrivacyMode::PublicSyntheticNonZdr);
    let request_sha256 =
        openrouter_request_sha256(&profile, &request).expect("preauthorization digest");
    profile
        .authorized_public_request_sha256
        .insert(request_sha256);
    let transport = FixtureTransport::responding(successful_response());
    let observer = transport.clone();
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter =
        OpenRouterAdapter::new(profile, &mut vault, handle_id, transport).expect("adapter");

    let admission = adapter
        .prepare_dispatch_admission(&request)
        .expect("side-effect-free dispatch admission");
    assert_eq!(observer.shared.lock().expect("observer").calls, 0);
    assert_eq!(admission.admission.provider, OPENROUTER_PROVIDER);
    assert_eq!(admission.admission.provider_model, MODEL);
    assert_eq!(admission.admission.request_budget_nano_usd, 0);
    assert_eq!(
        admission.admission.provider_request_sha256,
        Sha256Digest::hash(&admission.provider_request)
    );
    assert_eq!(
        admission.admission.routing_profile_sha256,
        Sha256Digest::hash(&admission.routing_profile_evidence)
    );

    let response = adapter
        .infer(&request, &mut || false)
        .expect("qualified fixture inference");
    assert_eq!(response.message.tool_calls.len(), 1);
    assert_eq!(response.message.tool_calls[0].name, "submit_result");
    assert_eq!(
        response.message.tool_calls[0].arguments,
        json!({"answer": "OK"})
    );
    assert_eq!(response.usage.input_tokens, 40);
    assert_eq!(response.usage.output_tokens, 12);
    let telemetry = adapter.last_telemetry().expect("telemetry");
    assert_eq!(telemetry.request_sha256, request_sha256);
    assert_eq!(telemetry.upstream_provider, PROVIDER);
    assert_eq!(
        telemetry.provider_reasoning_effort.as_deref(),
        Some("medium")
    );
    assert_eq!(telemetry.usage.cost_nano_usd, 0);
    assert_eq!(telemetry.campaign_cost_nano_usd, 0);
    let durable_usage = adapter
        .hosted_usage_evidence()
        .expect("convert durable usage")
        .expect("usage present");
    assert_eq!(durable_usage.provider, OPENROUTER_PROVIDER);
    assert_eq!(durable_usage.requested_model, MODEL);
    assert_eq!(durable_usage.input_tokens, 40);
    assert_eq!(durable_usage.output_tokens, 12);
    assert_eq!(durable_usage.cost_nano_usd, 0);
    assert_eq!(
        durable_usage.provider_request_sha256,
        admission.admission.provider_request_sha256
    );
    assert_eq!(
        durable_usage.routing_profile_sha256,
        admission.admission.routing_profile_sha256
    );
    assert_eq!(
        Sha256Digest::hash(adapter.last_provider_response().expect("raw response")),
        durable_usage.provider_response_sha256
    );

    let state = observer.shared.lock().expect("observer");
    assert_eq!(state.calls, 1);
    assert!(state.credential_matched);
    let body = state.request_body.as_ref().expect("captured request");
    assert_eq!(body["model"], MODEL);
    assert_eq!(body["reasoning"]["effort"], "medium");
    assert_eq!(body["provider"]["order"], json!([PROVIDER]));
    assert_eq!(body["provider"]["only"], json!([PROVIDER]));
    assert_eq!(body["provider"]["allow_fallbacks"], false);
    assert_eq!(body["provider"]["require_parameters"], true);
    assert_eq!(body["provider"]["data_collection"], "deny");
    assert_eq!(body["provider"]["zdr"], false);
    assert_eq!(body["provider"]["max_price"]["prompt"], 0);
    assert_eq!(body["provider"]["max_price"]["completion"], 0);
    assert_eq!(
        body["plugins"],
        json!([{"id": "context-compression", "enabled": false}])
    );
    assert!(body.get("parallel_tool_calls").is_none());
    assert!(
        !serde_json::to_vec(body)
            .expect("captured JSON")
            .windows(API_KEY.len())
            .any(|window| window == API_KEY)
    );
}

#[test]
fn provider_safe_tool_aliases_round_trip_to_canonical_platform_names() {
    let session_id = SessionId::new();
    let mut request = request(session_id, "Return OK through the declared dotted tool.");
    let canonical_name = "strategy.set";
    let digest = Sha256Digest::hash(canonical_name.as_bytes()).to_string();
    let provider_name = format!("lai_strategy_set_{}", &digest[..32]);
    request.tools[0].name = canonical_name.to_owned();
    request.tool_call_constraint = Some(ToolCallConstraint {
        name: canonical_name.to_owned(),
        arguments: json!({"answer": "OK"}),
    });

    let mut provider_response = successful_response();
    let mut response_body: Value =
        serde_json::from_slice(&provider_response.body).expect("fixture response JSON");
    response_body["choices"][0]["message"]["tool_calls"][0]["function"]["name"] =
        json!(provider_name);
    provider_response.body = serde_json::to_vec(&response_body).expect("aliased response JSON");
    provider_response.content_length = Some(provider_response.body.len().to_string());

    let transport = FixtureTransport::responding(provider_response);
    let observer = transport.clone();
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter = OpenRouterAdapter::new(
        profile(session_id, OpenRouterPrivacyMode::StrictZdr),
        &mut vault,
        handle_id,
        transport,
    )
    .expect("adapter");

    let response = adapter
        .infer(&request, &mut || false)
        .expect("aliased provider inference");
    assert_eq!(response.message.tool_calls[0].name, canonical_name);
    assert_eq!(
        response.message.tool_calls[0].arguments,
        json!({"answer": "OK"})
    );

    let state = observer.shared.lock().expect("observer");
    let body = state.request_body.as_ref().expect("captured request");
    assert_eq!(body["tools"][0]["function"]["name"], provider_name);
    assert_eq!(body["tool_choice"]["function"]["name"], provider_name);
    assert!(
        !serde_json::to_string(body)
            .expect("request JSON")
            .contains(canonical_name)
    );
}

#[test]
fn platform_owned_state_is_hidden_from_provider_transport() {
    use local_ai_core::tool_owned_state as owned;
    let session_id=SessionId::new();
    let state=owned::OwnedToolState {workspace_revision:Sha256Digest::hash(b"private snapshot"),new_handle:MessageId::new().to_string(),open_handles:vec![],open_write_ids:None,resources:None};
    let native=ToolDefinition {name:"project.map".into(),description:"Project map".into(),input_schema:json!({"type":"object","additionalProperties":false,"properties":{"expected_workspace_revision":{"type":"string"}},"required":["expected_workspace_revision"]})};
    let mut req=request(session_id,"Synthetic transport test");
    req.tools=owned::project(&[native],&state).unwrap();
    let transport=FixtureTransport::failing(OpenRouterTransportError::Dispatched {diagnostic:"synthetic transport ended"});
    let observer=transport.clone();
    let (_directory,mut vault,handle_id)=vault_with_handle(1);
    let mut adapter=OpenRouterAdapter::new(profile(session_id,OpenRouterPrivacyMode::StrictZdr),&mut vault,handle_id,transport).unwrap();
    assert!(adapter.infer(&req,&mut ||false).is_err());
    let observed=observer.shared.lock().unwrap();
    assert_eq!(observed.calls,1);
    let body=observed.request_body.as_ref().unwrap();
    let encoded=body.to_string();
    assert!(!encoded.contains(owned::META));
    assert!(!encoded.contains("expected_workspace_revision"));
    assert!(!encoded.contains(&state.workspace_revision.to_string()));
    assert_eq!(body["tools"][0]["function"]["parameters"],local_ai_core::tool_numbered::wire_schema(&req.tools[0].input_schema));
    assert!(owned::is_bound(&req.tools[0]));
}

#[test]
fn multiple_available_tools_keep_a_separate_single_call_response_limit() {
    let session_id = SessionId::new();
    let mut request = request(session_id, "Choose one relevant declared tool.");
    for name in ["file.read", "project.map"] {
        let mut definition = tool();
        definition.name = name.to_owned();
        request.tools.push(definition);
    }
    let mut single_call_profile = profile(session_id, OpenRouterPrivacyMode::StrictZdr);
    single_call_profile.max_tools = 3;
    single_call_profile.max_tool_calls = 1;

    let transport = FixtureTransport::responding(successful_response());
    let observer = transport.clone();
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter = OpenRouterAdapter::new(
        single_call_profile.clone(),
        &mut vault,
        handle_id,
        transport,
    )
    .expect("single-call adapter");
    let response = adapter
        .infer(&request, &mut || false)
        .expect("one call remains valid when multiple tools are available");
    assert_eq!(response.message.tool_calls.len(), 1);
    assert_eq!(
        observer
            .shared
            .lock()
            .expect("observer")
            .request_body
            .as_ref()
            .expect("captured request")["tools"]
            .as_array()
            .expect("tool definitions")
            .len(),
        3
    );
    assert_eq!(
        observer
            .shared
            .lock()
            .expect("observer")
            .request_body
            .as_ref()
            .expect("captured request")["parallel_tool_calls"],
        false
    );
    assert_eq!(
        observer
            .shared
            .lock()
            .expect("observer")
            .request_body
            .as_ref()
            .expect("captured request")["provider"]["require_parameters"],
        false
    );

    let mut multiple_call_response = successful_response();
    let mut response_body: Value =
        serde_json::from_slice(&multiple_call_response.body).expect("fixture response JSON");
    let mut second_call = response_body["choices"][0]["message"]["tool_calls"][0].clone();
    second_call["id"] = json!("call-provider-2");
    response_body["choices"][0]["message"]["tool_calls"]
        .as_array_mut()
        .expect("tool calls")
        .push(second_call);
    multiple_call_response.body =
        serde_json::to_vec(&response_body).expect("multiple-call response JSON");
    multiple_call_response.content_length = Some(multiple_call_response.body.len().to_string());
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter = OpenRouterAdapter::new(
        single_call_profile,
        &mut vault,
        handle_id,
        FixtureTransport::responding(multiple_call_response),
    )
    .expect("single-call adapter");
    assert!(matches!(
        adapter.infer(&request, &mut || false),
        Err(OpenRouterAdapterError::TooManyToolCalls)
    ));
}

#[test]
fn parallel_tool_control_is_sent_when_the_endpoint_attests_support() {
    let session_id = SessionId::new();
    let request = request(session_id, "Return OK through the declared tool.");
    let mut profile = profile(session_id, OpenRouterPrivacyMode::PublicSyntheticNonZdr);
    profile
        .catalog
        .supported_parameters
        .insert("parallel_tool_calls".to_owned());
    let request_sha256 =
        openrouter_request_sha256(&profile, &request).expect("preauthorization digest");
    profile
        .authorized_public_request_sha256
        .insert(request_sha256);
    let transport = FixtureTransport::responding(successful_response());
    let observer = transport.clone();
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter =
        OpenRouterAdapter::new(profile, &mut vault, handle_id, transport).expect("adapter");

    adapter
        .infer(&request, &mut || false)
        .expect("qualified fixture inference");

    let state = observer.shared.lock().expect("observer");
    let body = state.request_body.as_ref().expect("captured request");
    assert_eq!(body["parallel_tool_calls"], false);
    assert_eq!(body["provider"]["require_parameters"], true);
}

#[test]
fn catalog_without_effort_selection_can_map_low_to_explicit_provider_default_omission() {
    let session_id = SessionId::new();
    let mut request = request(session_id, "Return OK through the declared tool.");
    request.reasoning_effort = ReasoningEffort::Low;
    let mut profile = profile(session_id, OpenRouterPrivacyMode::PublicSyntheticNonZdr);
    profile.catalog.reasoning.supported_efforts = None;
    profile.catalog.reasoning.mandatory = false;
    profile.catalog.reasoning.default_enabled = false;
    profile.reasoning.low = None;
    profile.reasoning.high = None;
    profile.reasoning.provider_default = Some(ReasoningEffort::Low);
    profile.reasoning.supports_token_budget = false;
    let request_sha256 =
        openrouter_request_sha256(&profile, &request).expect("provider-default request digest");
    profile
        .authorized_public_request_sha256
        .insert(request_sha256);
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let adapter = OpenRouterAdapter::new(
        profile,
        &mut vault,
        handle_id,
        FixtureTransport::responding(successful_response()),
    )
    .expect("provider-default adapter");
    let admission = adapter
        .prepare_dispatch_admission(&request)
        .expect("provider-default dispatch admission");
    let body: Value =
        serde_json::from_slice(&admission.provider_request).expect("provider request JSON");
    assert!(
        body.get("reasoning").is_none(),
        "using an advertised disabled provider default must omit the parameter"
    );
}

#[test]
fn unauthorized_public_body_fails_before_consuming_the_vault_handle() {
    let session_id = SessionId::new();
    let authorized = request(session_id, "Authorized synthetic prompt.");
    let unauthorized = request(session_id, "Private or otherwise unreviewed prompt.");
    let mut profile = profile(session_id, OpenRouterPrivacyMode::PublicSyntheticNonZdr);
    profile.authorized_public_request_sha256.insert(
        openrouter_request_sha256(&profile, &authorized).expect("authorized request digest"),
    );
    let transport = FixtureTransport::responding(successful_response());
    let observer = transport.clone();
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter =
        OpenRouterAdapter::new(profile, &mut vault, handle_id, transport).expect("adapter");

    assert!(matches!(
        adapter.infer(&unauthorized, &mut || false),
        Err(OpenRouterAdapterError::PublicRequestNotAuthorized { .. })
    ));
    adapter
        .infer(&authorized, &mut || false)
        .expect("handle remained usable");
    assert_eq!(observer.shared.lock().expect("observer").calls, 1);
}

#[test]
fn stale_catalog_fails_before_consuming_the_vault_handle() {
    let session_id = SessionId::new();
    let request = request(session_id, "Strict ZDR fixture.");
    let mut stale_profile = profile(session_id, OpenRouterPrivacyMode::StrictZdr);
    stale_profile.catalog.captured_at_ms = now_ms() - 60_000;
    stale_profile.catalog_max_age = Duration::from_millis(1);
    let transport = FixtureTransport::responding(successful_response());
    let observer = transport.clone();
    let (_directory, mut vault, handle_id) = vault_with_handle(1);

    {
        let mut adapter =
            OpenRouterAdapter::new(stale_profile, &mut vault, handle_id, transport.clone())
                .expect("adapter");
        assert!(matches!(
            adapter.infer(&request, &mut || false),
            Err(OpenRouterAdapterError::StaleCatalogAttestation)
        ));
    }

    let mut adapter = OpenRouterAdapter::new(
        profile(session_id, OpenRouterPrivacyMode::StrictZdr),
        &mut vault,
        handle_id,
        transport,
    )
    .expect("fresh adapter");
    adapter
        .infer(&request, &mut || false)
        .expect("handle remained usable");
    assert_eq!(observer.shared.lock().expect("observer").calls, 1);
}

#[test]
fn non_zdr_profile_cannot_admit_private_content() {
    let session_id = SessionId::new();
    let mut profile = profile(session_id, OpenRouterPrivacyMode::PublicSyntheticNonZdr);
    profile.content_scope = OpenRouterContentScope::OwnerAuthorizedPrivate;
    profile
        .authorized_public_request_sha256
        .insert(Sha256Digest::hash(b"placeholder"));
    assert!(matches!(
        profile.validate(),
        Err(OpenRouterAdapterError::NonZdrPrivateContent)
    ));
}

#[test]
fn post_dispatch_failure_is_unknown_and_never_reports_the_secret() {
    let session_id = SessionId::new();
    let request = request(session_id, "Strict ZDR fixture.");
    let profile = profile(session_id, OpenRouterPrivacyMode::StrictZdr);
    let transport = FixtureTransport::failing(OpenRouterTransportError::Dispatched {
        diagnostic: "timeout",
    });
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter =
        OpenRouterAdapter::new(profile, &mut vault, handle_id, transport).expect("adapter");

    let error = adapter
        .infer(&request, &mut || false)
        .expect_err("outcome must be unknown");
    assert!(matches!(
        error,
        OpenRouterAdapterError::OutcomeUnknown { .. }
    ));
    assert_eq!(
        adapter.failure_disposition(&error),
        OpenRouterFailureDisposition::DispatchedOutcomeUnknown
    );
    assert!(!error.to_string().contains("fixture-secret"));
    assert!(!format!("{error:?}").contains("fixture-secret"));
}

#[test]
fn strict_zdr_request_sets_privacy_and_exact_provider_guards() {
    let session_id = SessionId::new();
    let request = request(session_id, "Strict ZDR fixture.");
    let profile = profile(session_id, OpenRouterPrivacyMode::StrictZdr);
    let transport = FixtureTransport::responding(successful_response());
    let observer = transport.clone();
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter =
        OpenRouterAdapter::new(profile, &mut vault, handle_id, transport).expect("adapter");
    adapter
        .infer(&request, &mut || false)
        .expect("strict fixture response");
    let state = observer.shared.lock().expect("observer");
    let body = state.request_body.as_ref().expect("captured request");
    assert_eq!(body["provider"]["zdr"], true);
    assert_eq!(body["provider"]["data_collection"], "deny");
    assert_eq!(body["provider"]["allow_fallbacks"], false);
}

#[test]
fn observed_cost_is_retained_even_when_the_local_budget_rejects_the_result() {
    let session_id = SessionId::new();
    let request = request(session_id, "Strict priced fixture.");
    let profile = profile(session_id, OpenRouterPrivacyMode::StrictZdr);
    let transport = FixtureTransport::responding(response_with_cost(json!(0.000_000_125)));
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter =
        OpenRouterAdapter::new(profile, &mut vault, handle_id, transport).expect("adapter");

    let error = adapter
        .infer(&request, &mut || false)
        .expect_err("observed cost must exceed the free ceiling");
    assert!(matches!(
        error,
        OpenRouterAdapterError::RequestCostExceeded {
            observed_nano_usd: 125,
            maximum_nano_usd: 0
        }
    ));
    assert_eq!(
        adapter.failure_disposition(&error),
        OpenRouterFailureDisposition::DispatchedUsageKnown
    );
    let telemetry = adapter.last_telemetry().expect("over-budget telemetry");
    assert_eq!(telemetry.usage.cost_nano_usd, 125);
    assert_eq!(telemetry.campaign_cost_nano_usd, 125);
}

#[test]
fn routing_profile_digest_covers_limits_and_budget_hierarchy() {
    let session_id = SessionId::new();
    let mut bounded = profile(session_id, OpenRouterPrivacyMode::StrictZdr);
    bounded.max_request_nano_usd = 500;
    bounded.max_campaign_nano_usd = 1_000;
    let evidence = openrouter_routing_profile_evidence(&bounded).expect("canonical profile");
    assert_eq!(
        openrouter_routing_profile_sha256(&bounded).unwrap(),
        Sha256Digest::hash(&evidence)
    );
    let original = Sha256Digest::hash(&evidence);
    bounded.transport_limits.body_timeout += Duration::from_millis(1);
    assert_ne!(
        openrouter_routing_profile_sha256(&bounded).unwrap(),
        original,
        "a consequential routing-profile change must alter admission identity"
    );
    bounded.max_request_nano_usd = 1_001;
    assert!(matches!(
        bounded.validate(),
        Err(OpenRouterAdapterError::InvalidProfile(_))
    ));
}

#[test]
fn received_http_error_retains_raw_evidence_and_is_unknown_cost() {
    let session_id = SessionId::new();
    let request = request(session_id, "Strict ZDR HTTP failure fixture.");
    let body = br#"{"error":{"message":"bounded fixture"}}"#.to_vec();
    let transport = FixtureTransport::responding(OpenRouterHttpResponse {
        status: 503,
        content_type: Some("application/json".into()),
        content_length: Some(body.len().to_string()),
        header_bytes: 128,
        body: body.clone(),
    });
    let (_directory, mut vault, handle_id) = vault_with_handle(1);
    let mut adapter = OpenRouterAdapter::new(
        profile(session_id, OpenRouterPrivacyMode::StrictZdr),
        &mut vault,
        handle_id,
        transport,
    )
    .expect("adapter");

    let error = adapter
        .infer(&request, &mut || false)
        .expect_err("HTTP failure");
    assert!(matches!(error, OpenRouterAdapterError::HttpStatus { .. }));
    assert_eq!(adapter.last_provider_response(), Some(body.as_slice()));
    assert!(adapter.last_telemetry().is_none());
    assert_eq!(
        adapter.failure_disposition(&error),
        OpenRouterFailureDisposition::DispatchedOutcomeUnknown
    );
}

#[test]
fn production_transport_rejects_a_non_openrouter_credential_before_network_dispatch() {
    let invalid = SecretValue::new(b"fixture-secret-never-log-and-long-enough".to_vec())
        .expect("bounded fixture secret");
    let limits = profile(SessionId::new(), OpenRouterPrivacyMode::StrictZdr).transport_limits;
    let error = UreqOpenRouterTransport
        .post_chat_completion(&invalid, b"{}", limits, &mut || false)
        .expect_err("invalid credential must fail locally");
    assert_eq!(error, OpenRouterTransportError::InvalidCredentialEncoding);
    assert!(!error.to_string().contains("fixture-secret"));
}
