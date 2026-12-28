#![cfg(unix)]

use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, InferenceMode, Locality, MessageId, ModelAdapter,
    ModelIdentity, ModelMessage, ModelOutputConstraint, ModelRequest, ModelRole, ReasoningEffort,
    SamplingParameters, SessionId, Sha256Digest, ToolCallConstraint, ToolDefinition,
};
use local_ai_model::{
    LlamaCppAdapterError, LlamaCppReasoningBudgetSupport, LlamaCppReasoningFormat,
    LlamaCppReasoningSupport, LlamaCppServerAdapter, LlamaCppServerProfile, ToolSchemaLimits,
    ToolSchemaValidator, UnixSseError, UnixSseLimits,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const ALIAS: &str = "fixture-model";
const FINGERPRINT: &str = "b1-fixture";

#[test]
fn cache_replay_diagnostic_changes_only_the_explicit_wire_cache_flag() {
    for enabled in [None, Some(false), Some(true)] {
        let temp = TempDir::new().unwrap();
        let server = serve_events(&temp, &[event(
            &json!([{"index":0,"finish_reason":"stop","delta":{"content":"done"}}]),
            Some(json!({"prompt_tokens":120,"completion_tokens":1})), None)]);
        let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).unwrap();
        adapter.set_diagnostic_prompt_cache(enabled);
        let request = request(vec![]);
        adapter.infer(&request, &mut || false).unwrap();
        let wire = server.join().unwrap();
        assert_eq!(wire["cache_prompt"], json!(enabled.unwrap_or(true)));
        assert_eq!(wire["temperature"], json!(0.0));
        assert_eq!(wire["max_tokens"], json!(request.max_output_tokens));
    }
}

fn vllm_profile(temp: &TempDir) -> LlamaCppServerProfile {
    let mut p = profile(temp, true);
    p.wire_protocol = local_ai_model::LlamaCppWireProtocol::VllmOpenAiV1;
    p.identity.runtime = "vllm".into();
    p.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    p.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    p.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    p
}

fn vllm_events(content: &str) -> Vec<Value> {
    let mut first = event(&json!([{"index":0,"delta":{"role":"assistant","reasoning":"PARENT_PRIVATE"}}]),
        Some(json!({"prompt_tokens":120,"completion_tokens":2})), None);
    first.as_object_mut().unwrap().remove("system_fingerprint");
    vec![first, event(&json!([{"index":0,"finish_reason":"stop","delta":{"content":content}}]),
        Some(json!({"prompt_tokens":120,"completion_tokens":7})), None)]
}

#[test]
fn provider_sse_errors_are_explicit_even_after_partial_output() {
    for partial in [false,true] {
        let temp=TempDir::new().unwrap();
        let mut events=Vec::new();
        if partial {events.push(event(&json!([{"index":0,"delta":{"content":"partial"}}]),None,None));}
        events.push(json!({"error":{"message":"Grammar error: Unimplemented keys: [\"not\"]",
            "type":"BadRequestError","code":400}}));
        let server=serve_vllm_events(&temp,&events);
        let mut adapter=LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();
        let error=adapter.infer(&request(vec![]),&mut ||false).unwrap_err();
        assert!(matches!(&error,LlamaCppAdapterError::ProviderStreamError(message)
            if message=="Grammar error: Unimplemented keys: [\"not\"]"),"{error}");
        server.join().unwrap();
    }
}

#[test]
fn provider_sse_error_message_is_bounded_on_unicode_boundaries() {
    let temp=TempDir::new().unwrap();
    let server=serve_vllm_events(&temp,&[json!({"error":{"message":"é".repeat(4096)}})]);
    let mut adapter=LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();
    let error=adapter.infer(&request(vec![]),&mut ||false).unwrap_err();
    assert!(matches!(error,LlamaCppAdapterError::ProviderStreamError(message)
        if message.chars().count()==2048));
    server.join().unwrap();
}

fn serve_vllm_events(temp:&TempDir,events:&[Value])->thread::JoinHandle<Value> {
    let listener=UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let response=encode_response(events);
    thread::spawn(move || {
        let (mut stream,_)=listener.accept().unwrap();
        let request=read_request(&mut stream);stream.write_all(&response).unwrap();request
    })
}

#[test]
fn vllm_decoder_projection_preserves_native_uniqueness_and_literal_property_data() {
    let schema=json!({"type":"object","additionalProperties":false,"required":["files","uniqueItems","literal"],
        "properties":{"files":{"type":"array","minItems":1,"maxItems":8,"uniqueItems":true,
            "items":{"type":"string","minLength":1}},
            "uniqueItems":{"type":"string","const":"a real property"},
            "literal":{"const":{"uniqueItems":true,"properties":{"uniqueItems":true}}}}});
    for duplicate in [false,true] {
        let temp=TempDir::new().unwrap();
        let output=json!({"files":if duplicate {vec!["read","read"]}else{vec!["read","write"]},
            "uniqueItems":"a real property","literal":{"uniqueItems":true,"properties":{"uniqueItems":true}}});
        let server=serve_vllm_events(&temp,&vllm_events(&output.to_string()));
        let mut adapter=LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();
        let mut req=request(vec![]);req.output_constraint=Some(ModelOutputConstraint {json_schema:schema.clone()});
        let original=req.clone();let result=adapter.infer(&req,&mut ||false);
        if duplicate {assert!(matches!(result,Err(LlamaCppAdapterError::InvalidGeneratedOutput {..})));}
        else {assert!(result.is_ok(),"{result:?}");}
        assert_eq!(req,original,"The durable request must keep its complete contract");
        let wire=server.join().unwrap();let generated=&wire["response_format"]["json_schema"]["schema"];
        assert!(generated["properties"]["files"].get("uniqueItems").is_none());
        assert_eq!(generated["properties"]["files"]["maxItems"],8);
        assert_eq!(generated["properties"]["files"]["items"]["minLength"],1);
        assert_eq!(generated["properties"]["uniqueItems"],schema["properties"]["uniqueItems"]);
        assert_eq!(generated["properties"]["literal"],schema["properties"]["literal"]);
    }
}

#[test]
fn vllm_flexible_order_outputs_keep_required_fields_and_reject_repeated_keys() {
    for (content,valid) in [
        (r#"{"body":"done","topic":"work","data":[null,true,1,-2,1.5,{"a":"b"}]}"#,true),
        (r#"{"topic":"work","data":[]}"#,false),
        (r#"{"body":"old","body":"new","topic":"work"}"#,false),
        (r#"{"body":"done","topic":"work","data":[{"a":1,"\u0061":2}]}"#,false),
    ] {
        let temp=TempDir::new().unwrap();let server=serve_vllm_events(&temp,&vllm_events(content));
        let mut req=request(vec![]);req.output_constraint=Some(ModelOutputConstraint {json_schema:json!({
            "type":"object","required":["topic","body"],"properties":{"topic":{"type":"string"},"body":{"type":"string"},"data":{"type":"array"}}})});
        let result=LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap().infer(&req,&mut ||false);
        assert_eq!(result.is_ok(),valid,"{content}: {result:?}");server.join().unwrap();
    }
}

#[test]
fn vllm_auto_preserves_full_contract_and_explicit_exact_call_const_guidance() {
    let temp=TempDir::new().unwrap();
    let listener=UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let server=thread::spawn(move || {
        let mut wires=vec![];
        for _ in 0..2 {
            let (mut stream,_)=listener.accept().unwrap();wires.push(read_request(&mut stream));
            let events=vec![
                event(&json!([{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call","type":"function",
                    "function":{"name":"file_read","arguments":"{\"path\":\"fixture.txt\"}"}}]}}]),None,None),
                event(&json!([{"index":0,"finish_reason":"tool_calls","delta":{}}]),
                    Some(json!({"prompt_tokens":120,"completion_tokens":7})),None)];
            stream.write_all(&encode_response(&events)).unwrap();
        }
        wires
    });
    let mut definition=tool();
    definition.input_schema["allOf"]=json!([{"required":["path"]}]);
    let original=definition.input_schema.clone();
    let mut req=request(vec![definition]);
    let mut adapter=LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();
    let ordinary=adapter.infer(&req,&mut ||false).unwrap();
    assert_eq!(ordinary.message.tool_calls[0].arguments,json!({"path":"fixture.txt"}));
    req.request_id=MessageId::new();
    req.tool_call_constraint=Some(ToolCallConstraint{name:"file_read".into(),arguments:json!({"path":"fixture.txt"})});
    let exact=adapter.infer(&req,&mut ||false).unwrap();
    assert_eq!(exact.message.tool_calls[0].arguments,json!({"path":"fixture.txt"}));
    let wires=server.join().unwrap();
    assert_eq!(wires[0]["tool_choice"],"auto");
    assert_eq!(wires[0]["tools"][0]["function"]["parameters"],original);
    assert!(wires[0]["tools"][0]["function"].get("strict").is_none());
    assert_eq!(wires[1]["tool_choice"],"required");
    assert_eq!(wires[1]["tools"][0]["function"]["strict"],true);
    assert_eq!(wires[1]["tools"][0]["function"]["parameters"],req.tool_call_constraint.unwrap().exact_input_schema());
}

#[test]
fn rejected_summary_retains_exact_response_for_bounded_correction_without_repeating_work() {
    for cold in [false, true] {
        for invalid in [r#"{"topic":"old","topic":"new","body":"settled"}"#,
            r#"{"topic":42,"body":"settled"}"#] {
            let temp = TempDir::new().unwrap();
            let listener = UnixListener::bind(temp.path().join("inference.sock")).unwrap();
            let invalid = invalid.to_owned();
            let expected = invalid.clone();
            let server = thread::spawn(move || {
                let mut wires = Vec::new();
                for index in 0..4 {
                    let (mut stream, _) = listener.accept().unwrap();
                    wires.push(read_request(&mut stream));
                    if index == 2 {
                        let body = json!({"count":120}).to_string();
                        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
                    } else {
                        let content = match index { 0=>"WORK_RESULT",1=>&invalid,
                            _=>r#"{"topic":"valid","body":"settled"}"# };
                        stream.write_all(&encode_response(&vllm_events(content))).unwrap();
                    }
                }
                wires
            });
            let mut adapter = LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();
            let mut parent = request(vec![tool()]);
            parent.summary_reserve_tokens = 32;
            let work = adapter.infer(&parent, &mut ||false).unwrap();
            let mut summary = parent.clone();
            summary.request_id = MessageId::new();
            summary.summary_reserve_tokens = 0;
            summary.max_output_tokens = 96;
            summary.messages.push(work.message.clone());
            summary.messages.push(ModelMessage {role:ModelRole::User,
                content:vec![ContentPart::Text("Summarize actual settled result".into())],
                reasoning_content:None,tool_calls:vec![]});
            summary.output_constraint = Some(ModelOutputConstraint {json_schema:json!({
                "type":"object","properties":{"topic":{"type":"string"},"body":{"type":"string"}},
                "required":["topic","body"],"additionalProperties":false})});
            if cold { adapter = LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap(); }
            let error = if cold {
                adapter.infer_replayed_context_summary(&summary,&parent,&work,&mut ||false)
            } else { adapter.infer_context_summary(&summary,&mut ||false) }.unwrap_err();
            let LlamaCppAdapterError::RejectedSummaryOutput {detail, response} = error else {
                panic!("rejected summary must retain typed response")
            };
            assert!(!detail.is_empty());
            assert_eq!(response.message.content,vec![ContentPart::Text(expected.clone())]);
            assert_eq!(response.request_id,summary.request_id);
            assert_eq!(response.usage.output_tokens,7);
            assert_eq!(adapter.last_telemetry().unwrap().usage.output_tokens,7);
            let mut retry = summary.clone(); retry.request_id = MessageId::new();
            retry.max_output_tokens -= u32::try_from(response.usage.output_tokens).unwrap();
            retry.messages.push(response.message.clone());
            retry.messages.push(ModelMessage {role:ModelRole::User,
                content:vec![ContentPart::Text("Correct duplicate keys/type; no tool execution".into())],
                reasoning_content:None,tool_calls:vec![]});
            assert_eq!(adapter.preflight_context_summary(&retry,&mut ||false).unwrap().unwrap().input_tokens,120);
            let corrected = adapter.infer_context_summary(&retry,&mut ||false).unwrap();
            assert_eq!(corrected.message.content,vec![ContentPart::Text(r#"{"topic":"valid","body":"settled"}"#.into())]);
            assert!(adapter.infer_context_summary(&summary,&mut ||false).is_err());
            let wires=server.join().unwrap();
            assert_eq!(wires.len(),4,"one work inference, two summaries and one count");
            assert_eq!(wires[2]["messages"],wires[3]["messages"]);
            assert_eq!(wires[3]["tool_choice"],"none");
            assert_eq!(wires[3]["max_tokens"],89);
            assert_eq!(wires[3]["tools"],wires[1]["tools"]);
            let history=wires[3]["messages"].as_array().unwrap();
            assert!(history.iter().any(|m|m["content"]==expected));
        }
    }
}

#[test]
fn vllm_full_source_summary_and_nested_parent_restore_preserve_bound_reasoning() {
    let temp = TempDir::new().unwrap();
    let listener = UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let server = thread::spawn(move || {
        let mut wires = Vec::new();
        for (index, count) in [true, false, false, true, false, true, false].into_iter().enumerate() {
            let (mut stream, _) = listener.accept().unwrap();
            wires.push(read_request(&mut stream));
            if count {
                let body = json!({"count":120}).to_string();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
            } else {
                let content = if index >= 4 {r#"{"topic":"Repair","body":"Actual settled outcome."}"#} else {"WORK_RESULT"};
                stream.write_all(&encode_response(&vllm_events(content))).unwrap();
            }
        }
        wires
    });
    let mut p=vllm_profile(&temp);
    p.chat_template_boolean_options.insert("platform_history_before_fresh_state".into(),true);
    p.chat_template_boolean_options.insert("platform_tools_before_fresh_state".into(),true);
    let mut adapter = LlamaCppServerAdapter::new(p.clone()).unwrap();
    adapter.enable_stable_platform_prefix();
    let mut work = request(vec![tool()]);
    work.messages[0].content=vec![ContentPart::Text(format!(
        "contract\n[CONTROLLER_CONTEXT_V1]\n{}\n[END_CONTROLLER_CONTEXT]\n[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n[]\n[END_UNTRUSTED_RETRIEVED_DATA]",
        json!([{"stable_id":"clock","class":"trusted_time","content":"retained time"}])
    ))];
    work.reasoning_effort = ReasoningEffort::High;
    work.max_reasoning_tokens = Some(64);
    work.summary_reserve_tokens = 32;
    assert_eq!(adapter.preflight(&work,&mut ||false).unwrap().unwrap().input_tokens,120);
    let response = adapter.infer(&work,&mut ||false).unwrap();
    assert_eq!(response.message.reasoning_content.as_deref(),Some("PARENT_PRIVATE"));
    let snapshot = adapter.preserve_parent_context(&mut ||false).unwrap().unwrap();
    assert_eq!(snapshot.receipt()["physical_kv_snapshot"],false);
    let mut child = work.clone(); child.request_id = MessageId::new();
    child.messages[1].content = vec![ContentPart::Text("NESTED_CHILD".into())];
    adapter.infer(&child,&mut ||false).unwrap();
    adapter.restore_parent_context(snapshot,&mut ||false).unwrap();
    let mut summary = work.clone(); summary.request_id = MessageId::new();
    summary.messages.push(response.message.clone());
    summary.messages.push(ModelMessage {role:ModelRole::User,
        content:vec![ContentPart::Text("Actual settled tool result: failed; no external effect.".into())],
        reasoning_content:None, tool_calls:vec![]});
    summary.output_constraint = Some(ModelOutputConstraint {json_schema:json!({
        "type":"object","properties":{"topic":{"type":"string"},"body":{"type":"string"}},
        "required":["topic","body"],"additionalProperties":false})});
    let mut changed = summary.clone();
    changed.messages[0].content = vec![ContentPart::Text("forged parent".into())];
    assert!(matches!(adapter.preflight_context_summary(&changed,&mut ||false),Err(LlamaCppAdapterError::ContextContinuation(_))));
    assert_eq!(adapter.preflight_context_summary(&summary,&mut ||false).unwrap().unwrap().input_tokens,120);
    let result = adapter.infer_context_summary(&summary,&mut ||false).unwrap();
    assert_eq!(result.usage.output_tokens,7);
    assert!(adapter.infer_context_summary(&summary,&mut ||false).is_err());
    summary.summary_reserve_tokens=0;
    summary.max_output_tokens=96;
    let mut cold=LlamaCppServerAdapter::new(p).unwrap();
    cold.enable_stable_platform_prefix();
    assert_eq!(cold.preflight_replayed_context_summary(&summary,&work,&response,&mut ||false).unwrap().input_tokens,120);
    cold.infer_replayed_context_summary(&summary,&work,&response,&mut ||false).unwrap();
    let wires = server.join().unwrap();
    assert_eq!(wires[0]["chat_template_kwargs"]["reasoning_effort"],"medium");
    assert_eq!(wires[1]["thinking_token_budget"],64);
    assert!(wires[1].get("grammar").is_none());
    assert!(wires[1].get("reasoning_budget_tokens").is_none());
    for i in [3,4] {
        assert!(wires[i]["messages"].as_array().unwrap().iter().any(|m|m["reasoning"]=="PARENT_PRIVATE"));
        assert_eq!(wires[i]["chat_template_kwargs"]["preserve_thinking"],true);
        assert!(!wires[i].to_string().contains("NESTED_CHILD"));
    }
    assert_eq!(wires[3]["messages"],wires[4]["messages"]);
    assert_eq!(wires[3]["messages"],wires[5]["messages"],"cold token count must use the warm summary layout");
    assert_eq!(wires[4]["messages"],wires[6]["messages"],"cold inference must use the warm summary layout");
    assert_eq!(wires[4]["chat_template_kwargs"],wires[6]["chat_template_kwargs"]);
    assert!(wires[5]["chat_template_kwargs"]["platform_system_prefix"].as_str().is_some());
    assert!(wires[5]["chat_template_kwargs"]["platform_system_suffix"].as_str().is_some());
    assert_eq!(wires[4]["response_format"]["type"],"json_schema");
    assert_eq!(wires[4]["tool_choice"],"none");
}

#[test]
fn vllm_stream_requires_attested_fingerprint_and_monotonic_usage() {
    for missing_fingerprint in [false,true] {
        let temp = TempDir::new().unwrap();
        let listener = UnixListener::bind(temp.path().join("inference.sock")).unwrap();
        let server = thread::spawn(move || {
            let (mut stream,_) = listener.accept().unwrap();
            let wire = read_request(&mut stream);
            assert!(wire.get("return_progress").is_none());
            assert_eq!(wire["stream_options"], json!({
                "include_usage": true,
                "continuous_usage_stats": true,
            }));
            let mut events = vllm_events("DONE");
            if missing_fingerprint {
                for e in &mut events { e.as_object_mut().unwrap().remove("system_fingerprint"); }
            } else {
                events[1]["usage"]["completion_tokens"] = json!(1);
            }
            stream.write_all(&encode_response(&events)).unwrap();
        });
        let mut adapter = LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();
        assert!(adapter.infer(&request(vec![]),&mut ||false).is_err());
        assert!(adapter.last_telemetry().is_none());
        server.join().unwrap();
    }
}

#[test]
fn vllm_cancellation_closes_owned_stream_without_llama_cleanup_routes() {
    let temp=TempDir::new().unwrap();
    let listener=UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let server=thread::spawn(move || {
        let (mut stream,_)=listener.accept().unwrap();
        read_request(&mut stream);
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut byte=[0];
        assert_eq!(stream.read(&mut byte).unwrap(),0);
    });
    let mut adapter=LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();
    let mut calls=0;
    assert!(matches!(adapter.infer(&request(vec![]),&mut || {calls+=1; calls>5}),
        Err(LlamaCppAdapterError::Transport(UnixSseError::Cancelled))));
    server.join().unwrap();
}

fn identity() -> ModelIdentity {
    ModelIdentity {
        model: "fixture/resident".to_owned(),
        model_revision: "revision".to_owned(),
        artifact_sha256: Sha256Digest::hash(b"fixture-model"),
        quantization: "Q6_K".to_owned(),
        runtime: "llama.cpp".to_owned(),
        runtime_revision: "b10488-9d77fa1".to_owned(),
        hardware_profile: "fixture-host".to_owned(),
        inference_mode: InferenceMode::Resident,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    }
}

fn profile(temp: &TempDir, tools_enabled: bool) -> LlamaCppServerProfile {
    LlamaCppServerProfile {
        wire_protocol: local_ai_model::LlamaCppWireProtocol::LlamaCpp,
        bearer_token_file: None,
        identity: identity(),
        socket_path: temp.path().join("inference.sock"),
        model_alias: ALIAS.to_owned(),
        expected_system_fingerprint: FINGERPRINT.to_owned(),
        context_size: 4096,
        request_timeout: Duration::from_secs(2),
        control_timeout: Duration::from_secs(1),
        cancellation_settle_timeout: Duration::from_secs(1),
        poll_interval: Duration::from_millis(10),
        transport_limits: UnixSseLimits::default(),
        tool_schema_limits: ToolSchemaLimits::default(),
        max_output_bytes: 1024 * 1024,
        max_reasoning_bytes: 1024 * 1024,
        max_tool_calls: 32,
        tools_enabled,
        tool_choice: local_ai_model::LlamaCppToolChoice::Auto,
        parallel_tool_calls: tools_enabled,
        reasoning_support: LlamaCppReasoningSupport::Disabled,
        reasoning_budget_support: LlamaCppReasoningBudgetSupport::Disabled,
        reasoning_format: LlamaCppReasoningFormat::None,
        chat_template_boolean_options: BTreeMap::new(),
    }
}

fn request(tools: Vec<ToolDefinition>) -> ModelRequest {
    ModelRequest {
        request_id: MessageId::new(),
        session_id: SessionId::new(),
        messages: vec![
            ModelMessage {
                role: ModelRole::System,
                content: vec![ContentPart::Text("Answer directly.".to_owned())],
                reasoning_content: None,
                tool_calls: Vec::new(),
            },
            ModelMessage {
                role: ModelRole::User,
                content: vec![ContentPart::Text("Run the fixture.".to_owned())],
                reasoning_content: None,
                tool_calls: Vec::new(),
            },
        ],
        tools,
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        sampling: SamplingParameters::greedy(),
        summary_reserve_tokens: 0,
        max_output_tokens: 128,
        context_budget_tokens: 4096,
    }
}

#[test]
fn platform_owned_state_is_hidden_from_exact_tokenization_transport() {
    use local_ai_core::tool_owned_state as owned;
    let temp=TempDir::new().unwrap();
    let listener=UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let server=thread::spawn(move || {
        let (mut stream,_)=listener.accept().unwrap();
        let wire=read_request(&mut stream);
        let body=json!({"input_tokens":21}).to_string();
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
        wire
    });
    let state=owned::OwnedToolState {workspace_revision:Sha256Digest::hash(b"private snapshot"),new_handle:MessageId::new().to_string(),open_handles:vec![],open_write_ids:None,resources:None};
    let native=ToolDefinition {name:"project.map".into(),description:"Project map".into(),input_schema:json!({"type":"object","additionalProperties":false,"properties":{"expected_workspace_revision":{"type":"string"}},"required":["expected_workspace_revision"]})};
    let tools=owned::project(&[native],&state).unwrap();
    let retained=request(tools);
    let adapter=LlamaCppServerAdapter::new(profile(&temp,true)).unwrap();
    assert_eq!(adapter.count_input_tokens(&retained,&mut ||false).unwrap(),21);
    assert!(owned::is_bound(&retained.tools[0]),"durable request keeps its binding");
    let wire=server.join().unwrap();
    let encoded=wire.to_string();
    assert!(!encoded.contains(owned::META));
    assert!(!encoded.contains("expected_workspace_revision"));
    assert!(!encoded.contains(&state.workspace_revision.to_string()));
    assert_eq!(wire["tools"][0]["function"]["parameters"],local_ai_core::tool_numbered::wire_schema(&retained.tools[0].input_schema));
}

#[test]
fn platform_prefix_count_and_generation_share_exact_layout_and_cache_keys() {
    let temp = TempDir::new().unwrap();
    let listener = UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let worker = thread::spawn(move || {
        let mut wires = Vec::new();
        for tokens in [10, 20] {
            let (mut stream, _) = listener.accept().unwrap();
            wires.push(read_request(&mut stream));
            let body = json!({"input_tokens":tokens}).to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
        let (mut stream, _) = listener.accept().unwrap();
        wires.push(read_request(&mut stream));
        let (usage, timings) = final_metrics(20, 2);
        stream.write_all(&encode_response(&[
            event(&json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":"OK"}}]),None,None),
            event(&json!([{"index":0,"finish_reason":"stop","delta":{}}]),Some(usage),Some(timings)),
        ])).unwrap();
        drop(stream);
        serve_session_cleanup(&listener);
        wires
    });
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).unwrap();
    adapter.enable_exact_token_cache(local_ai_model::LlamaCppExactTokenCache::default());
    let mut req = request(vec![tool()]);
    let payload = json!([{"stable_id":"clock","class":"trusted_time","source_ids":["clock:100"],"integrity_sha256":"unchanged-original-lineage","content":"observed=100"},{"stable_id":"goal","class":"active_goal","content":"keep task"}]);
    req.messages[0].content = vec![ContentPart::Text(format!(
        "original contract\n[CONTROLLER_CONTEXT_V1]\n{}\n[END_CONTROLLER_CONTEXT]\n[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n[]\n[END_UNTRUSTED_RETRIEVED_DATA]",
        payload
    ))];
    let retained = req.clone();
    assert_eq!(adapter.count_input_tokens(&req, &mut || false).unwrap(), 10);
    adapter.enable_stable_platform_prefix();
    assert_eq!(adapter.count_input_tokens(&req, &mut || false).unwrap(), 20);
    assert_eq!(adapter.count_input_tokens(&req, &mut || false).unwrap(), 20); // safe projected-body reuse
    assert_eq!(
        adapter
            .infer(&req, &mut || false)
            .unwrap()
            .usage
            .input_tokens,
        20
    );
    assert_eq!(req, retained);
    let wires = worker.join().unwrap();
    assert_ne!(wires[0]["messages"], wires[1]["messages"]);
    assert_eq!(wires[1], wires[2]);
    assert_eq!(wires[0]["tools"], wires[1]["tools"]);
    assert_eq!(wires[1]["messages"].as_array().unwrap().len(), 2);
    assert_eq!(wires[1]["messages"][0]["role"], "system");
    assert!(
        wires[1]["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("observed=100")
    );
}

#[test]
fn held_context_summary_sends_only_suffix_and_rejects_mismatched_parent() {
    held_context_summary_fixture(false, false, false, false);
}

#[test]
fn cold_resume_summary_replays_complete_context_without_rerunning_work_or_tools() {
    let temp = TempDir::new().unwrap();
    let listener = UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let work_wire = read_request(&mut stream);
        let (usage, timings) = final_metrics(1000, 20);
        stream.write_all(&encode_response(&[
            event(&json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant",
                "tool_calls":[{"index":0,"id":"settled-read","type":"function",
                "function":{"name":"file_read","arguments":"{\"path\":\"source.txt\"}"}}]}}]), None, None),
            event(&json!([{"index":0,"finish_reason":"tool_calls","delta":{}}]), Some(usage), Some(timings)),
        ])).unwrap();
        drop(stream); serve_session_cleanup(&listener);
        let (mut stream, _) = listener.accept().unwrap();
        let counted = read_request(&mut stream);
        let body = json!({"input_tokens":1200}).to_string();
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
        drop(stream);
        let (mut stream, _) = listener.accept().unwrap();
        let summary_wire = read_request(&mut stream);
        let (usage, timings) = final_metrics(1200, 30);
        stream.write_all(&encode_response(&[
            event(&json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":"{\"topic\":\"source review\",\"body\":\"Settled result preserved.\"}"}}]), None, None),
            event(&json!([{"index":0,"finish_reason":"stop","delta":{}}]), Some(usage), Some(timings)),
        ])).unwrap();
        drop(stream); serve_session_cleanup(&listener);
        (work_wire, counted, summary_wire)
    });
    let mut warm = LlamaCppServerAdapter::new(profile(&temp,true)).unwrap();
    let mut parent = request(vec![tool()]);
    parent.summary_reserve_tokens = 64;
    parent.messages[1].content = vec![ContentPart::Text("COMPLETE_OLD_SOURCE_界".repeat(40))];
    let response = warm.infer(&parent,&mut ||false).unwrap();
    assert_eq!(response.message.tool_calls.len(),1);
    let mut summary = parent.clone();
    summary.request_id = MessageId::new(); summary.summary_reserve_tokens = 0;
    summary.max_output_tokens = 80;
    summary.messages.push(response.message.clone());
    summary.messages.push(ModelMessage {role:ModelRole::Tool,
        content:vec![ContentPart::ToolResult {call_id:response.message.tool_calls[0].call_id,
            result:json!({"status":"passed","text":"EXACT_SETTLED_RESULT"})}],
        reasoning_content:None,tool_calls:vec![]});
    summary.messages.push(ModelMessage {role:ModelRole::User,
        content:vec![ContentPart::Text("Summarize observed work; do not execute tools.".into())],
        reasoning_content:None,tool_calls:vec![]});
    summary.output_constraint=Some(ModelOutputConstraint {json_schema:json!({"type":"object",
        "required":["topic","body"],"properties":{"topic":{"type":"string"},"body":{"type":"string"}},"additionalProperties":false})});
    assert!(matches!(warm.preflight_replayed_context_summary(&summary,&parent,&response,&mut ||false),
        Err(LlamaCppAdapterError::ContextContinuation(_))));
    drop(warm); // No native/adapter held-parent state survives this restart.
    let mut cold = LlamaCppServerAdapter::new(profile(&temp,true)).unwrap();
    for change in 0..5 {
        let mut wrong=summary.clone();
        match change {
            0=>wrong.messages[1].content=vec![ContentPart::Text("CHANGED_SOURCE".into())],
            1=>wrong.tools.clear(),
            2=>wrong.messages[3].content=vec![ContentPart::ToolResult {call_id:MessageId::new(),result:json!({})}],
            3=>wrong.session_id=SessionId::new(),
            _=>wrong.max_output_tokens=parent.max_output_tokens-u32::try_from(response.usage.output_tokens).unwrap()+1,
        }
        assert!(matches!(cold.preflight_replayed_context_summary(&wrong,&parent,&response,&mut ||false),
            Err(LlamaCppAdapterError::ContextContinuation(_))));
    }
    assert_eq!(cold.preflight_replayed_context_summary(&summary,&parent,&response,&mut ||false)
        .unwrap().input_tokens,1200);
    assert!(cold.infer_replayed_context_summary(&summary,&parent,&response,&mut ||false)
        .unwrap().message.tool_calls.is_empty());
    assert!(matches!(cold.preflight_replayed_context_summary(&summary,&parent,&response,&mut ||false),
        Err(LlamaCppAdapterError::ContextContinuation(_))));
    let (work, count, wire)=server.join().unwrap();
    for request in [count,wire] {
        assert!(request.to_string().contains("COMPLETE_OLD_SOURCE_界"));
        assert!(request.to_string().contains("EXACT_SETTLED_RESULT"));
        assert_eq!(request["tools"],work["tools"]);
        assert_eq!(request["messages"].as_array().unwrap().len(),5);
        assert_eq!(request["tool_choice"],"none"); assert_eq!(request["parse_tool_calls"],false);
        assert!(request.get("continue_from_completion_id").is_none());
    }
}

#[test]
fn platform_prefix_keeps_summary_bound_to_projected_native_parent() {
    held_context_summary_fixture(true, false, false, false);
}

#[test]
fn held_context_summary_recovers_output_limited_partial_tool_without_executing_it() {
    held_context_summary_fixture(false, true, false, false);
}

#[test]
fn held_context_summary_retry_uses_latest_completion_without_replaying_source() {
    held_context_summary_fixture(false, false, true, false);
}

#[test]
fn held_context_summary_counts_capacity_pressure_before_caller_clamps_generation() {
    held_context_summary_fixture(false, false, false, true);
}

fn held_context_summary_fixture(stable_prefix: bool, output_limited: bool, retry: bool, capacity_pressure: bool) {
    let temp = TempDir::new().unwrap();
    let listener = UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let server = thread::spawn(move || {
        let (usage, timings) = final_metrics(1000, 20);
        let (mut stream, _) = listener.accept().unwrap();
        let work_wire = read_request(&mut stream);
        let delta = if output_limited {
            json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant",
                "tool_calls":[{"index":0,"id":"partial-call","type":"function",
                "function":{"name":"file_read","arguments":"{\"path\":"}}]}}])
        } else {
            json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":"WORK_RAW_RESULT"}}])
        };
        stream.write_all(&encode_response(&[
            event(&delta, None, None),
            event(&json!([{"index":0,"finish_reason":if output_limited {"length"} else {"stop"},"delta":{}}]), Some(usage), Some(timings)),
        ])).unwrap();
        drop(stream);
        serve_session_cleanup(&listener);
        let (mut preflight, _) = listener.accept().unwrap();
        let count_wire = read_request(&mut preflight);
        let result = json!({"success":!capacity_pressure,"message":if capacity_pressure {"held context, suffix and generation exceed slot capacity"}else{"ok"},"continuation":{"version":1,"parent_id":"chatcmpl-fixture","input_tokens":1100,"held_tokens":1020,"cached_tokens":1019,"suffix_tokens":80,"context_tokens":4096}}).to_string();
        write!(
            preflight,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            result.len(),
            result
        )
        .unwrap();
        drop(preflight);
        let (mut stream, _) = listener.accept().unwrap();
        let summary_wire = read_request(&mut stream);
        let (usage, timings) = final_metrics(1100, 30);
        let mut summary_events = [
            event(&json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":"{\"topic\":\"Repair\",\"body\":\"Call rejected; no file changed.\"}"}}]), None, None),
            event(&json!([{"index":0,"finish_reason":"stop","delta":{}}]), Some(usage), Some(timings)),
        ];
        if retry {
            for event in &mut summary_events { event["id"] = json!("chatcmpl-summary"); }
        }
        stream.write_all(&encode_response(&summary_events)).unwrap();
        drop(stream);
        serve_session_cleanup(&listener);
        let retry_wire = if retry {
            let (mut preflight, _) = listener.accept().unwrap();
            let count = read_request(&mut preflight);
            assert_eq!(count["id"], "chatcmpl-summary");
            let result = json!({"success":true,"continuation":{"version":1,"parent_id":"chatcmpl-summary","input_tokens":1200}}).to_string();
            write!(preflight, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", result.len(),result).unwrap();
            drop(preflight);
            let (mut stream, _) = listener.accept().unwrap();
            let wire = read_request(&mut stream);
            let (usage, timings) = final_metrics(1200, 15);
            stream.write_all(&encode_response(&[
                event(&json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":"{\"topic\":\"Repair\",\"body\":\"Pending patch.\"}"}}]), None, None),
                event(&json!([{"index":0,"finish_reason":"stop","delta":{}}]), Some(usage), Some(timings)),
            ])).unwrap();
            drop(stream);
            serve_session_cleanup(&listener);
            Some(wire)
        } else { None };
        (work_wire, count_wire, summary_wire, retry_wire)
    });
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).unwrap();
    let mut work = request(vec![tool()]);
    if stable_prefix {
        adapter.enable_stable_platform_prefix();
        work.messages[0].content = vec![ContentPart::Text(concat!(
            "original contract\n[CONTROLLER_CONTEXT_V1]\n",
            "[{\"stable_id\":\"clock\",\"class\":\"trusted_time\",\"content\":\"CURRENT_TIME\"},",
            "{\"stable_id\":\"goal\",\"class\":\"active_goal\",\"content\":\"STABLE_OWNER_GOAL\"}]",
            "\n[END_CONTROLLER_CONTEXT]\n",
            "[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n",
            "[]\n[END_UNTRUSTED_RETRIEVED_DATA]"
        ).into())];
    }
    work.messages[1].content = vec![ContentPart::Text(
        "OLD_EVIDENCE_ONLY_IN_HELD_CONTEXT".repeat(2000),
    )];
    let response = adapter.infer(&work, &mut || false).unwrap();
    if output_limited {
        assert_eq!(response.finish_reason, FinishReason::OutputLimit);
        assert!(response.message.tool_calls.is_empty());
        assert_eq!(response.incomplete_tool_calls.len(), 1);
    }
    let mut summary = work.clone();
    summary.request_id = MessageId::new();
    summary.messages.push(response.message);
    summary.messages.push(ModelMessage {
        role: ModelRole::User,
        content: vec![ContentPart::Text(
            "Required rolling summary. Actual settled outcome: rejected; no file changed.".into(),
        )],
        reasoning_content: None,
        tool_calls: vec![],
    });
    summary.output_constraint = Some(ModelOutputConstraint {
        json_schema: json!({"type":"object","required":["topic","body"],"additionalProperties":false,"properties":{"topic":{"type":"string"},"body":{"type":"string"}}}),
    });
    if capacity_pressure {summary.max_output_tokens=3500;}
    let mut stale = summary.clone();
    stale.messages[0].content = vec![ContentPart::Text("CHANGED_PARENT".into())];
    assert!(matches!(
        adapter.preflight_context_summary(&stale, &mut || false),
        Err(LlamaCppAdapterError::ContextContinuation(_))
    ));
    assert_eq!(
        adapter
            .preflight_context_summary(&summary, &mut || false)
            .unwrap()
            .unwrap()
            .input_tokens,
        1100
    );
    if capacity_pressure {summary.max_output_tokens=2000;}
    let result = adapter
        .infer_context_summary(&summary, &mut || false)
        .unwrap();
    assert_eq!(adapter.working_telemetry(work.request_id).unwrap().usage, response.usage);
    assert_eq!(adapter.last_telemetry().unwrap().usage, result.usage);
    assert!(adapter.working_telemetry(summary.request_id).is_none());
    assert!(result.message.tool_calls.is_empty());
    assert!(matches!(
        adapter.infer_context_summary(&summary, &mut || false),
        Err(LlamaCppAdapterError::ContextContinuation(_))
    ));
    if retry {
        let mut recovery = summary.clone();
        recovery.request_id = MessageId::new();
        recovery.messages.push(result.message.clone());
        recovery.messages.push(ModelMessage {
            role: ModelRole::User,
            content: vec![ContentPart::Text("Summary rejected as oversized. Shorten it within the remaining reserve.".into())],
            reasoning_content: None,
            tool_calls: vec![],
        });
        let mut stale = recovery.clone();
        stale.messages[1].content = vec![ContentPart::Text("CHANGED_SOURCE".into())];
        assert!(matches!(adapter.preflight_context_summary(&stale, &mut || false), Err(LlamaCppAdapterError::ContextContinuation(_))));
        assert_eq!(adapter.preflight_context_summary(&recovery, &mut || false).unwrap().unwrap().input_tokens, 1200);
        assert!(adapter.infer_context_summary(&recovery, &mut || false).unwrap().message.tool_calls.is_empty());
        assert!(matches!(adapter.infer_context_summary(&recovery, &mut || false), Err(LlamaCppAdapterError::ContextContinuation(_))));
    }
    let (work_wire, count_wire, wire, retry_wire) = server.join().unwrap();
    if let Some(retry_wire) = retry_wire {
        assert_eq!(retry_wire["continue_from_completion_id"], "chatcmpl-summary");
        assert_eq!(retry_wire["tool_choice"], "none");
        let wire_text = retry_wire.to_string();
        assert!(wire_text.contains("Summary rejected as oversized"));
        assert!(!wire_text.contains("OLD_EVIDENCE_ONLY_IN_HELD_CONTEXT"));
        assert!(!wire_text.contains("Call rejected; no file changed"));
    }
    if stable_prefix {
        let system = work_wire["messages"][0]["content"].as_str().unwrap();
        assert!(system.find("STABLE_OWNER_GOAL") < system.find("CURRENT_TIME"));
    }
    assert!(
        work_wire
            .to_string()
            .contains("OLD_EVIDENCE_ONLY_IN_HELD_CONTEXT")
    );
    for suffix in [&count_wire, &wire] {
        assert!(
            !suffix
                .to_string()
                .contains("OLD_EVIDENCE_ONLY_IN_HELD_CONTEXT")
        );
        assert!(!suffix.to_string().contains("WORK_RAW_RESULT"));
        assert_eq!(suffix["continue_from_completion_id"], "chatcmpl-fixture");
        assert_eq!(suffix["messages"].as_array().unwrap().len(), 2);
        assert!(
            suffix["messages"][1]["content"]
                .as_str()
                .unwrap()
                .contains("no file changed")
        );
        assert!(suffix.get("tools").is_none());
    }
    if capacity_pressure {
        assert_eq!(count_wire["max_tokens"],3500);
        assert_eq!(wire["max_tokens"],2000);
    }
    assert_eq!(count_wire["action"], "continuation_preflight");
    assert_eq!(wire["tool_choice"], "none");
    assert_eq!(wire["parse_tool_calls"], false);
    assert!(wire.get("grammar").is_some() || wire.get("response_format").is_some());
}

#[test]
#[ignore = "owner-authorized isolated native held-context verification"]
fn held_context_native_probe() {
    let spec: Value = serde_json::from_slice(
        &std::fs::read(std::env::var("LOCAL_AI_HELD_CONTEXT_PROBE_SPEC").unwrap()).unwrap(),
    )
    .unwrap();
    let output = spec["output"].as_str().unwrap();
    let temp = TempDir::new().unwrap();
    let mut p = profile(&temp, true);
    p.identity = serde_json::from_value(spec["model_identity"].clone()).unwrap();
    p.socket_path = spec["socket"].as_str().unwrap().into();
    p.model_alias = spec["alias"].as_str().unwrap().into();
    p.expected_system_fingerprint = spec["fingerprint"].as_str().unwrap().into();
    if spec["wire_protocol"].as_str() == Some("strata-held-context-v1") {
        p.wire_protocol = local_ai_model::LlamaCppWireProtocol::StrataHeldContextV1;
        p.bearer_token_file = Some(spec["bearer_token_file"].as_str().unwrap().into());
    } else if spec["wire_protocol"].as_str() == Some("vllm-openai-v1") {
        p.wire_protocol = local_ai_model::LlamaCppWireProtocol::VllmOpenAiV1;
    }
    p.context_size = 65536;
    p.request_timeout = Duration::from_secs(600);
    p.control_timeout = Duration::from_secs(30);
    p.cancellation_settle_timeout = Duration::from_secs(45);
    p.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    p.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    p.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    p.chat_template_boolean_options
        .insert("enable_thinking".into(), true);
    p.chat_template_boolean_options
        .insert("preserve_thinking".into(), true);
    p.parallel_tool_calls = false;
    let mut adapter = LlamaCppServerAdapter::new(p).unwrap();
    adapter
        .enable_stream_journal(
            std::path::Path::new(output).with_extension("stream.jsonl"),
            4 * 1024 * 1024,
        )
        .unwrap();
    let mut work = request(vec![tool()]);
    work.context_budget_tokens = 65536;
    work.max_output_tokens = 9048;
    work.summary_reserve_tokens = 7000;
    work.reasoning_effort = ReasoningEffort::High;
    work.max_reasoning_tokens = Some(1024);
    work.sampling = serde_json::from_value(spec["sampling"].clone()).unwrap();
    work.messages[0].content = vec![ContentPart::Text("This is an isolated transport and rolling-memory component check. The tool reads a fixed local fixture.".into())];
    work.messages[1].content = vec![ContentPart::Text(format!(
        "Project constraint to retain: cobalt57. {} Read fixtures/context-boundary.txt using file_read, then wait for its actual result.",
        "Earlier work reviewed the module boundaries; preserve the stated project constraint. "
            .repeat(spec["prompt_repetitions"].as_u64().unwrap_or(180) as usize)
    ))];
    work.tool_call_constraint = Some(ToolCallConstraint {
        name: "file_read".into(),
        arguments: json!({"path":"fixtures/context-boundary.txt"}),
    });
    let force_output_limit = spec["force_output_limit"].as_bool().unwrap_or(false);
    if force_output_limit {
        work.max_output_tokens = 32;
        work.summary_reserve_tokens = 0;
        work.max_reasoning_tokens = Some(0);
        work.tool_call_constraint.as_mut().unwrap().arguments =
            json!({"path":format!("fixtures/{}.txt", "uncompleted-boundary-".repeat(80))});
    }
    let work_count = adapter.preflight(&work, &mut || false).unwrap().unwrap();
    let response = adapter.infer(&work, &mut || false).unwrap();
    assert_eq!(response.usage.input_tokens, work_count.input_tokens);
    std::fs::write(output,serde_json::to_vec_pretty(&json!({"work":response,"work_completion_id":adapter.last_telemetry().map(|t|&t.completion_id)})).unwrap()).unwrap();
    if spec["nested_child"].as_bool().unwrap_or(false) {
        let started=Instant::now();
        let snapshot=adapter.preserve_parent_context(&mut || false).unwrap().unwrap();
        let captured=snapshot.receipt().clone();
        let mut child=work.clone(); child.request_id=MessageId::new(); child.summary_reserve_tokens=0;
        child.tools.clear(); child.historical_tool_names.clear(); child.tool_call_constraint=None;
        child.max_output_tokens=128; child.max_reasoning_tokens=Some(0);
        child.messages=vec![ModelMessage {role:ModelRole::User,
            content:vec![ContentPart::Text(format!("{} Reply exactly CHILD_DONE.","Different independent research about astronomy and ocean tides. ".repeat(500)))],reasoning_content:None,tool_calls:vec![]}];
        let child_response=adapter.infer(&child,&mut || false).unwrap();
        let restored=adapter.restore_parent_context(snapshot,&mut || false).unwrap();
        if spec["wire_protocol"] == "vllm-openai-v1" {
            assert_eq!(restored["physical_kv_snapshot"], false);
        } else {
            assert!(restored["continuation"]["cached_tokens"].as_u64().unwrap()>1000);
        }
        let path=std::path::Path::new(output).with_extension("nested-parent.json");
        std::fs::write(path,serde_json::to_vec_pretty(&json!({"capture":captured,"child_request_id":child.request_id,"child":child_response,"restore":restored,"elapsed_ms":started.elapsed().as_millis()})).unwrap()).unwrap();
    }
    let mut summary = work.clone();
    summary.request_id = MessageId::new();
    summary.messages.push(response.message.clone());
    if force_output_limit {
        assert_eq!(response.finish_reason, FinishReason::OutputLimit);
        assert!(response.message.tool_calls.is_empty());
        summary.messages.push(ModelMessage {role:ModelRole::User,
            content:vec![ContentPart::Text("Required final rolling summary. Return topic and body. Retain cobalt57 and this actual outcome: generation hit its output limit; no tool was executed and the file read remains pending. Next: finish the pending read. Do not claim it succeeded.".into())],
            reasoning_content:None,tool_calls:vec![]});
    } else {
        assert_eq!(response.message.tool_calls.len(), 1);
        let call = &response.message.tool_calls[0];
        assert_eq!(
            call.arguments,
            json!({"path":"fixtures/context-boundary.txt"})
        );
        let actual = std::fs::read_to_string(spec["fixture"].as_str().unwrap()).unwrap();
        summary.messages.push(ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: call.call_id,
                result: json!({"status":"succeeded","output":actual}),
            }],
            reasoning_content: None,
            tool_calls: vec![],
        });
        summary.messages.push(ModelMessage {role:ModelRole::User,content:vec![ContentPart::Text("Required final rolling summary. Return only Topic and Body in the required JSON schema. Retain the earlier project constraint, the actual file-read result, and the next step: verify module boundaries. Do not claim any other action happened. Merge useful prior context rather than stacking summaries.".into())],reasoning_content:None,tool_calls:vec![]});
    }
    summary.max_reasoning_tokens = Some(1024);
    summary.tool_call_constraint = None;
    summary.max_output_tokens = 7000;
    summary.summary_reserve_tokens = 0;
    summary.output_constraint = Some(ModelOutputConstraint {
        json_schema: json!({"type":"object","required":["topic","body"],"additionalProperties":false,"properties":{"topic":{"type":"string"},"body":{"type":"string"}}}),
    });
    // A live caller can supply the actual production compaction contract,
    // rather than only exercising a minimal Topic/Body fixture.
    if let Some(path)=spec["compaction_schema_path"].as_str() {
        summary.output_constraint=Some(ModelOutputConstraint {
            json_schema:serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap(),
        });
        summary.reasoning_effort=ReasoningEffort::Max;
        summary.max_reasoning_tokens=Some(4096);
        if let Some(instruction)=spec["compaction_fixture_instruction"].as_str() {
            summary.messages.last_mut().unwrap().content.push(ContentPart::Text(instruction.into()));
        }
    }
    let preflight = adapter
        .preflight_context_summary(&summary, &mut || false)
        .unwrap()
        .unwrap();
    let done = adapter
        .infer_context_summary(&summary, &mut || false)
        .unwrap();
    let telemetry = adapter.last_telemetry().unwrap();
    let timed = telemetry.timings;
    let body = done
        .message
        .content
        .iter()
        .filter_map(|p| {
            if let ContentPart::Text(s) = p {
                Some(s.as_str())
            } else {
                None
            }
        })
        .collect::<String>();
    let parsed: Value = serde_json::from_str(&body).unwrap();
    std::fs::write(output,serde_json::to_vec_pretty(&json!({"work":response,"summary_preflight":{"input_tokens":preflight.input_tokens,"counter_identity":preflight.counter_identity},"summary":done,"summary_timings":timed.map(|t|json!({"cached_tokens":t.cache_tokens,"new_tokens":t.prompt_tokens,"prefill_ms":t.prompt_milliseconds,"output_tokens":t.predicted_tokens})),"summary_content":parsed})).unwrap()).unwrap();
    assert_eq!(done.usage.input_tokens, preflight.input_tokens);
    if spec["wire_protocol"] != "vllm-openai-v1" {
        let timed = timed.expect("native llama/Strata timing evidence");
        assert!(timed.cache_tokens >= response.usage.input_tokens);
        assert!(timed.prompt_tokens < 1000, "summary may only process the suffix and undecoded native tail");
    } else { assert!(timed.is_none(), "never fabricate native llama timings for vLLM"); }
    assert!(parsed["body"].as_str().unwrap().contains("cobalt57"));
    if force_output_limit {
        assert!(
            parsed["body"]
                .as_str()
                .unwrap()
                .to_lowercase()
                .contains("pending")
        );
    } else {
        assert!(parsed["body"].as_str().unwrap().contains("azimuth41"));
    }
}

#[test]
fn ordinary_generation_cannot_consume_the_reserved_summary_capacity() {
    let temp = TempDir::new().unwrap();
    let (usage, timings) = final_metrics(19, 2);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{ "index":0,"finish_reason":null,"delta":{"role":"assistant","content":"done"}}]),
                None,
                None,
            ),
            event(
                &json!([{ "index":0,"finish_reason":"stop","delta":{}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, false)).unwrap();
    let mut work = request(Vec::new());
    work.summary_reserve_tokens = 26;
    adapter.infer(&work, &mut || false).unwrap();
    let wire = server.join().unwrap();
    assert_eq!(wire["max_tokens"], 102);
    assert_eq!(work.max_output_tokens, 128);
}

#[test]
fn qualified_per_request_reasoning_budget_reaches_the_exact_wire_field() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(19, 2);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": "done"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut supported = profile(&temp, false);
    supported.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    supported.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    supported.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    supported
        .chat_template_boolean_options
        .insert("enable_thinking".to_owned(), true);
    let mut adapter = LlamaCppServerAdapter::new(supported).expect("reasoning adapter");
    let mut bounded = request(Vec::new());
    bounded.reasoning_effort = ReasoningEffort::High;
    bounded.max_reasoning_tokens = Some(64);
    adapter
        .infer(&bounded, &mut || false)
        .expect("bounded reasoning request");
    let wire = server.join().expect("fixture server");
    assert_eq!(wire["reasoning_budget_tokens"], 64);
    assert_eq!(wire["reasoning_effort"], "medium");
    assert_eq!(wire["chat_template_kwargs"]["enable_thinking"], true);
}

#[test]
fn shared_pool_reserve_is_subtracted_once_at_the_wire_boundary() {
    let temp = TempDir::new().unwrap();
    let (usage, timings) = final_metrics(78_263, 2);
    let server = serve_events(&temp, &[
        event(&json!([{ "index":0,"finish_reason":null,"delta":{"role":"assistant","content":"done"}}]), None, None),
        event(&json!([{ "index":0,"finish_reason":"stop","delta":{}}]), Some(usage), Some(timings)),
    ]);
    let mut supported = profile(&temp, false);
    supported.context_size = 98_304;
    supported.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    supported.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    supported.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    let mut adapter = LlamaCppServerAdapter::new(supported).unwrap();
    let mut work = request(Vec::new());
    work.context_budget_tokens = 98_304;
    work.reasoning_effort = ReasoningEffort::High;
    work.max_reasoning_tokens = Some(1823);
    work.summary_reserve_tokens = 9831;
    work.max_output_tokens = 10_210; // R206's doubly reduced total.
    assert!(matches!(adapter.infer(&work, &mut || false),
        Err(LlamaCppAdapterError::InvalidReasoningTokenBudget)));
    work.max_output_tokens = 98_304 - 78_263; // Includes the reserve exactly once.
    adapter.infer(&work, &mut || false).unwrap();
    let wire = server.join().unwrap();
    assert_eq!(wire["max_tokens"], 10_210);
    assert_eq!(wire["reasoning_budget_tokens"], 1823);
    assert_eq!(work.max_output_tokens, 20_041);
}

#[test]
fn zero_reasoning_budget_uses_the_hard_non_thinking_template_boundary() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(19, 2);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": "done"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut supported = profile(&temp, false);
    supported.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    supported.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    supported.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    supported.chat_template_boolean_options = BTreeMap::from([
        ("enable_thinking".to_owned(), true),
        ("preserve_thinking".to_owned(), true),
    ]);
    let mut adapter = LlamaCppServerAdapter::new(supported).expect("reasoning adapter");
    let mut bounded = request(Vec::new());
    bounded.reasoning_effort = ReasoningEffort::Max;
    bounded.max_reasoning_tokens = Some(0);
    adapter
        .infer(&bounded, &mut || false)
        .expect("zero-budget request");

    let wire = server.join().expect("fixture server");
    assert_eq!(wire["reasoning_budget_tokens"], 0);
    assert_eq!(wire["reasoning_effort"], "none");
    assert_eq!(wire["chat_template_kwargs"]["enable_thinking"], false);
    assert_eq!(wire["chat_template_kwargs"]["preserve_thinking"], true);
}

#[test]
fn unqualified_or_oversized_reasoning_budgets_fail_before_socket_access() {
    let temp = TempDir::new().expect("tempdir");
    let mut unqualified = LlamaCppServerAdapter::new(profile(&temp, false)).expect("adapter");
    let mut bounded = request(Vec::new());
    bounded.max_reasoning_tokens = Some(64);
    assert!(matches!(
        unqualified.infer(&bounded, &mut || false),
        Err(LlamaCppAdapterError::UnsupportedReasoningBudget)
    ));

    let mut supported = profile(&temp, false);
    supported.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    supported.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    supported.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    let mut adapter = LlamaCppServerAdapter::new(supported).expect("reasoning adapter");
    bounded.reasoning_effort = ReasoningEffort::High;
    bounded.max_reasoning_tokens = Some(bounded.max_output_tokens + 1);
    assert!(matches!(
        adapter.infer(&bounded, &mut || false),
        Err(LlamaCppAdapterError::InvalidReasoningTokenBudget)
    ));
}

#[test]
fn budget_capability_without_reasoning_support_is_an_invalid_profile() {
    let temp = TempDir::new().expect("tempdir");
    let mut invalid = profile(&temp, false);
    invalid.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    assert!(matches!(
        LlamaCppServerAdapter::new(invalid),
        Err(LlamaCppAdapterError::InvalidProfileField(
            "reasoning budgets require qualified reasoning support"
        ))
    ));
}

#[test]
fn remote_owner_authorized_session_accepts_a_supervised_unix_tunnel() {
    let temp = TempDir::new().expect("tempdir");
    let mut tunneled = profile(&temp, true);
    tunneled.identity.locality = Locality::Remote;
    tunneled.identity.egress_policy = EgressPolicy::OwnerAuthorizedSession;
    let adapter = LlamaCppServerAdapter::new(tunneled).expect("remote tunneled adapter");
    assert_eq!(adapter.identity().locality, Locality::Remote);
    assert_eq!(
        adapter.identity().egress_policy,
        EgressPolicy::OwnerAuthorizedSession
    );
}

#[test]
fn resident_llama_transport_rejects_mismatched_locality_and_egress() {
    let temp = TempDir::new().expect("tempdir");
    let mut same_machine_egress = profile(&temp, false);
    same_machine_egress.identity.egress_policy = EgressPolicy::OwnerAuthorizedSession;
    assert!(matches!(
        LlamaCppServerAdapter::new(same_machine_egress),
        Err(LlamaCppAdapterError::UnsafeIdentity)
    ));

    let mut persistent_remote = profile(&temp, false);
    persistent_remote.identity.locality = Locality::Remote;
    persistent_remote.identity.egress_policy = EgressPolicy::OwnerAuthorizedPersistent;
    assert!(matches!(
        LlamaCppServerAdapter::new(persistent_remote),
        Err(LlamaCppAdapterError::UnsafeIdentity)
    ));
}

fn tool() -> ToolDefinition {
    ToolDefinition {
        name: "file_read".to_owned(),
        description: "Read one project file.".to_owned(),
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": false
        }),
    }
}

fn process_tool() -> ToolDefinition {
    ToolDefinition {
        name: "process.run".to_owned(),
        description: "Run one admitted foreground process.".to_owned(),
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "program": {"type": "string"},
                "arguments": {"type": "array", "items": {"type": "string"}},
                "working_directory": {"type": ["string", "null"]},
                "environment": {"type": "object", "additionalProperties": {"type": "string"}},
                "timeout_ms": {"type": "integer", "minimum": 1}
            },
            "required": [
                "program",
                "arguments",
                "working_directory",
                "environment",
                "timeout_ms"
            ],
            "additionalProperties": false
        }),
    }
}

fn draft_append_tool() -> ToolDefinition {
    ToolDefinition {
        name: "draft.append".to_owned(),
        description: "Append one bounded continuation to an open staged draft.".to_owned(),
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "draft_id": {"type": "string"},
                "expected_version": {"type": "integer", "minimum": 1},
                "expected_offset": {"type": "integer", "minimum": 0},
                "expected_workspace_revision": {"type": "string"},
                "content": {"type": "string"}
            },
            "required": [
                "draft_id", "expected_version", "expected_offset",
                "expected_workspace_revision", "content"
            ],
            "additionalProperties": false
        }),
    }
}

fn structured_output_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "status": {"type": "string", "enum": ["passed", "failed"]},
            "attempts": {"type": "integer", "minimum": 0}
        },
        "required": ["status", "attempts"],
        "additionalProperties": false
    })
}

fn event(choices: &Value, usage: Option<Value>, timings: Option<Value>) -> Value {
    let mut event = json!({
        "id": "chatcmpl-fixture",
        "model": ALIAS,
        "system_fingerprint": FINGERPRINT,
        "object": "chat.completion.chunk",
        "choices": choices,
    });
    if let Some(usage) = usage {
        event["usage"] = usage;
    }
    if let Some(timings) = timings {
        event["timings"] = timings;
    }
    event
}

fn final_metrics(prompt: u64, completion: u64) -> (Value, Value) {
    (
        json!({
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": prompt + completion
        }),
        json!({
            "cache_n": 0,
            "prompt_n": prompt,
            "predicted_n": completion,
            "prompt_ms": 10.0,
            "predicted_ms": 20.0
        }),
    )
}

fn serve_events(temp: &TempDir, events: &[Value]) -> thread::JoinHandle<Value> {
    let listener = UnixListener::bind(temp.path().join("inference.sock")).expect("bind fixture");
    let response = encode_response(events);
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept fixture request");
        let request = read_request(&mut stream);
        stream.write_all(&response).expect("write SSE response");
        drop(stream);
        serve_session_cleanup(&listener);
        request
    })
}

fn serve_json_response(temp: &TempDir, status: u16, body: Value) -> thread::JoinHandle<Value> {
    let listener = UnixListener::bind(temp.path().join("inference.sock")).expect("bind fixture");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept fixture request");
        let request = read_request(&mut stream);
        let body = serde_json::to_vec(&body).expect("response JSON");
        write!(
            stream,
            "HTTP/1.1 {status} State\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .expect("response head");
        stream.write_all(&body).expect("response body");
        request
    })
}

fn serve_session_cleanup(listener: &UnixListener) {
    let (mut delete, _) = listener.accept().expect("accept session delete");
    let delete_request = read_headers(&mut delete);
    assert!(delete_request.starts_with("DELETE /v1/stream?conv_id="));
    delete
        .write_all(
            b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
        )
        .expect("write session deletion");
    drop(delete);

    let (mut slots, _) = listener.accept().expect("accept slot readiness");
    let slots_request = read_headers(&mut slots);
    assert!(slots_request.starts_with("GET /slots?fail_on_no_slot=1 HTTP/1.1\r\n"));
    slots
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]",
        )
        .expect("write slot readiness");
}

fn read_headers(stream: &mut std::os::unix::net::UnixStream) -> String {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let count = stream.read(&mut buffer).expect("read request headers");
        assert_ne!(count, 0, "request ended before headers");
        request.extend_from_slice(&buffer[..count]);
        if request.windows(4).any(|part| part == b"\r\n\r\n") {
            return String::from_utf8(request).expect("request headers UTF-8");
        }
    }
}

fn encode_response(events: &[Value]) -> Vec<u8> {
    let mut response =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec();
    for event in events {
        let data = format!(
            "data: {}\n\n",
            serde_json::to_string(event).expect("event JSON")
        );
        write_chunk(&mut response, data.as_bytes());
    }
    write_chunk(&mut response, b"data: [DONE]\n\n");
    response.extend_from_slice(b"0\r\n\r\n");
    response
}

fn read_request(stream: &mut std::os::unix::net::UnixStream) -> Value {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let count = stream.read(&mut buffer).expect("read request");
        assert_ne!(count, 0, "request ended before body");
        request.extend_from_slice(&buffer[..count]);
        let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") else {
            continue;
        };
        let header_end = header_end + 4;
        let headers = std::str::from_utf8(&request[..header_end]).expect("headers UTF-8");
        let length = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .expect("content length")
            .parse::<usize>()
            .expect("numeric content length");
        if request.len() >= header_end + length {
            return serde_json::from_slice(&request[header_end..header_end + length])
                .expect("request JSON");
        }
    }
}

fn write_chunk(writer: &mut impl Write, bytes: &[u8]) {
    write!(writer, "{:X}\r\n", bytes.len()).expect("chunk size");
    for fragment in bytes.chunks(7) {
        writer.write_all(fragment).expect("chunk fragment");
    }
    writer.write_all(b"\r\n").expect("chunk terminator");
}

#[test]
fn provider_neutral_text_request_round_trips_with_exact_identity() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(19, 5);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": null}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"content": "LOCAL_"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"content": "MODEL_OK"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, false)).expect("adapter");
    let expected_request_id = request(Vec::new()).request_id;
    let mut model_request = request(Vec::new());
    model_request.request_id = expected_request_id;
    let response = adapter
        .infer(&model_request, &mut || false)
        .expect("text inference");
    assert_eq!(response.request_id, expected_request_id);
    assert_eq!(response.model, identity());
    assert_eq!(response.finish_reason, FinishReason::Stop);
    assert_eq!(response.usage.input_tokens, 19);
    assert_eq!(response.usage.output_tokens, 5);
    assert_eq!(
        response.message.content,
        [ContentPart::Text("LOCAL_MODEL_OK".to_owned())]
    );
    assert!(response.message.reasoning_content.is_none());
    assert!(response.message.tool_calls.is_empty());
    let telemetry = adapter.last_telemetry().expect("telemetry");
    assert_eq!(telemetry.completion_id, "chatcmpl-fixture");
    assert_eq!(telemetry.event_count, 4);

    let wire = server.join().expect("fixture server");
    assert_eq!(wire["model"], ALIAS);
    assert_eq!(wire["stream"], true);
    assert_eq!(wire["reasoning_effort"], "none");
    assert_eq!(wire["reasoning_format"], "none");
    assert!(wire.get("reasoning_budget_tokens").is_none());
    assert!(wire.get("tools").is_none());
    assert_eq!(wire["messages"][1]["content"], "Run the fixture.");
}

#[test]
fn passive_stream_journal_retains_live_deltas_without_changing_response() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(11, 2);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": "A"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "stop", "delta": {"content": "B"}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let journal = temp.path().join("private/live/model-stream.jsonl");
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, false)).expect("adapter");
    adapter
        .enable_stream_journal(journal.clone(), 64 * 1024)
        .expect("attach passive journal");
    let model_request = request(Vec::new());
    let response = adapter
        .infer(&model_request, &mut || false)
        .expect("observed inference");
    assert_eq!(response.message.content, [ContentPart::Text("AB".into())]);
    server.join().expect("fixture server");

    let rows = std::fs::read_to_string(journal)
        .expect("read journal")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("journal JSONL row"))
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["kind"], "turn_start");
    assert_eq!(rows[1]["kind"], "sse_data");
    assert_eq!(rows[3]["kind"], "turn_end");
    assert!(rows.iter().all(|row| {
        row["request_id"] == model_request.request_id.to_string()
            && row["observed_at_ms"].as_u64().is_some()
    }));
    let first_event: Value =
        serde_json::from_str(rows[1]["data"].as_str().expect("SSE data string"))
            .expect("SSE event JSON");
    assert_eq!(first_event["choices"][0]["delta"]["content"], "A");
}

#[test]
fn passive_stream_journal_rotates_losslessly_without_changing_model_response() {
    use std::io::Read as _;
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(11, 2);
    let text = "x".repeat(40_000);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":text}}]),
                None,
                None,
            ),
            event(
                &json!([{"index":0,"finish_reason":"stop","delta":{"content":text}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let journal = temp.path().join("private/live/model-stream.jsonl");
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    let prefix =
        serde_json::to_string(&json!({"kind":"turn_end", "request_id":"prior", "padding":""}))
            .unwrap();
    let old = prefix.replace(
        "\"padding\":\"\"",
        &format!(
            "\"padding\":\"{}\"",
            " ".repeat(64 * 1024 - prefix.len() - 1)
        ),
    ) + "\n";
    assert_eq!(old.len(), 64 * 1024);
    std::fs::write(&journal, &old).unwrap();
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, false)).unwrap();
    adapter
        .enable_stream_journal(journal.clone(), 64 * 1024)
        .unwrap();
    let response = adapter.infer(&request(Vec::new()), &mut || false).unwrap();
    server.join().unwrap();
    assert_eq!(
        response.message.content,
        [ContentPart::Text(text.repeat(2))]
    );
    let mut previous_rows = String::new();
    let archives = std::fs::read_dir(journal.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "gz"))
        .collect::<Vec<_>>();
    assert_eq!(archives.len(), 1);
    flate2::read::GzDecoder::new(std::fs::File::open(&archives[0]).unwrap())
        .read_to_string(&mut previous_rows)
        .unwrap();
    let current = std::fs::read_to_string(&journal).unwrap();
    let rows = (previous_rows + &current)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0]["request_id"], "prior");
    assert_eq!(rows[1]["kind"], "turn_start");
    assert_eq!(rows[4]["kind"], "turn_end");
    assert_eq!(
        rows.iter().filter(|row| row["kind"] == "sse_data").count(),
        2
    );
    assert!(std::fs::metadata(&journal).unwrap().len() < 128 * 1024);
    assert!(std::fs::metadata(&archives[0]).unwrap().len() < 4_096);
}

#[test]
fn exact_runtime_counts_complete_chat_request_without_generation() {
    let temp = TempDir::new().expect("tempdir");
    let server = serve_json_response(&temp, 200, json!({"input_tokens": 37}));
    let adapter = LlamaCppServerAdapter::new(profile(&temp, false)).expect("adapter");
    assert_eq!(
        adapter
            .count_input_tokens(&request(Vec::new()), &mut || false)
            .expect("runtime token count"),
        37
    );
    let wire = server.join().expect("fixture server");
    assert_eq!(wire["model"], ALIAS);
    assert_eq!(wire["messages"][0]["role"], "system");
    assert_eq!(wire["messages"][1]["content"], "Run the fixture.");
}

#[test]
fn exact_count_reuse_binds_full_request_and_runtime_profile() {
    let temp = TempDir::new().expect("tempdir");
    let server = serve_json_response(&temp, 200, json!({"input_tokens": 37}));
    let cache = local_ai_model::LlamaCppExactTokenCache::default();
    let original_profile = profile(&temp, false);
    let mut adapter = LlamaCppServerAdapter::new(original_profile.clone()).unwrap();
    adapter.enable_exact_token_cache(cache.clone());
    let original = request(Vec::new());
    assert_eq!(
        adapter
            .count_input_tokens(&original, &mut || false)
            .unwrap(),
        37
    );
    server.join().unwrap(); // No server remains: the same body must reuse the exact count.
    let mut second = LlamaCppServerAdapter::new(original_profile.clone()).unwrap();
    second.enable_exact_token_cache(cache.clone());
    assert_eq!(
        second.count_input_tokens(&original, &mut || false).unwrap(),
        37
    );
    let mut new_dispatch = original.clone();
    new_dispatch.request_id = MessageId::new();
    assert_eq!(
        second
            .count_input_tokens(&new_dispatch, &mut || false)
            .unwrap(),
        37
    );
    let mut invalid_budget = original.clone();
    invalid_budget.max_output_tokens = 0;
    assert!(
        second
            .count_input_tokens(&invalid_budget, &mut || false)
            .is_err()
    );
    let mut changed_tools = original.clone();
    changed_tools.tools.push(ToolDefinition {
        name: "file.read".into(),
        description: "read".into(),
        input_schema: json!({"type":"object"}),
    });
    assert!(
        second
            .count_input_tokens(&changed_tools, &mut || false)
            .is_err()
    );
    let mut changed = original.clone();
    changed.messages[1]
        .content
        .push(ContentPart::Text("changed owner requirement".into()));
    assert!(second.count_input_tokens(&changed, &mut || false).is_err());
    let mut changed_profile = original_profile;
    changed_profile
        .chat_template_boolean_options
        .insert("enable_thinking".into(), true);
    let mut third = LlamaCppServerAdapter::new(changed_profile).unwrap();
    third.enable_exact_token_cache(cache.clone());
    assert!(third.count_input_tokens(&original, &mut || false).is_err());
    assert!(second.count_input_tokens(&original, &mut || true).is_err());
    cache.clear();
    assert!(second.count_input_tokens(&original, &mut || false).is_err());
}

#[test]
fn exact_count_reuse_separates_stable_projection_and_retains_invalid_input_checks() {
    let temp = TempDir::new().unwrap();
    let cache = local_ai_model::LlamaCppExactTokenCache::default();
    let mut req = request(Vec::new());
    req.messages[0].content = vec![ContentPart::Text(format!(
        "contract\n[CONTROLLER_CONTEXT_V1]\n{}\n[END_CONTROLLER_CONTEXT]\n[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n[]\n[END_UNTRUSTED_RETRIEVED_DATA]",
        json!([
            {"class":"trusted_time","stable_id":"time","content":"now"},
            {"class":"active_goal","stable_id":"goal","content":"owner task"}
        ])
    ))];
    let p = profile(&temp, false);
    let mut ordinary = LlamaCppServerAdapter::new(p.clone()).unwrap();
    ordinary.enable_exact_token_cache(cache.clone());
    let server = serve_json_response(&temp, 200, json!({"input_tokens": 37}));
    assert_eq!(ordinary.count_input_tokens(&req, &mut || false).unwrap(), 37);
    server.join().unwrap();

    let mut projected = LlamaCppServerAdapter::new(p.clone()).unwrap();
    projected.enable_exact_token_cache(cache.clone());
    projected.enable_stable_platform_prefix();
    // A count validated under a different projection cannot bypass rendering.
    assert!(projected.count_input_tokens(&req, &mut || false).is_err());
    std::fs::remove_file(temp.path().join("inference.sock")).unwrap();
    let server = serve_json_response(&temp, 200, json!({"input_tokens": 41}));
    assert_eq!(projected.count_input_tokens(&req, &mut || false).unwrap(), 41);
    let wire = server.join().unwrap();
    let system = wire["messages"][0]["content"].as_str().unwrap();
    assert!(system.find("owner task").unwrap() < system.find("now").unwrap());
    let mut another = LlamaCppServerAdapter::new(p).unwrap();
    another.enable_stable_platform_prefix();
    another.enable_exact_token_cache(cache.clone());
    req.request_id = MessageId::new();
    assert_eq!(another.count_input_tokens(&req, &mut || false).unwrap(), 41);
    assert_eq!(ordinary.count_input_tokens(&req, &mut || false).unwrap(), 37);
    let mut changed = req.clone();
    changed.messages[1].content.push(ContentPart::Text("new requirement".into()));
    assert!(another.count_input_tokens(&changed, &mut || false).is_err());
    changed = req.clone();
    changed.max_output_tokens = 0;
    assert!(another.count_input_tokens(&changed, &mut || false).is_err());
    changed = req.clone();
    changed.messages[0].content = vec![ContentPart::Text(
        "contract\n[CONTROLLER_CONTEXT_V1]\nmalformed".into(),
    )];
    assert!(another.count_input_tokens(&changed, &mut || false).is_err());
    assert!(another.count_input_tokens(&req, &mut || true).is_err());
    cache.clear();
    assert!(another.count_input_tokens(&req, &mut || false).is_err());
}

#[test]
fn vllm_validated_count_reuse_keeps_projection_profile_content_and_validation_bound() {
    let temp=TempDir::new().unwrap();let cache=local_ai_model::LlamaCppExactTokenCache::default();
    let mut req=request(vec![tool()]);
    req.messages[0].content=vec![ContentPart::Text(format!(
        "contract\n[CONTROLLER_CONTEXT_V1]\n{}\n[END_CONTROLLER_CONTEXT]\n[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n[]\n[END_UNTRUSTED_RETRIEVED_DATA]",
        json!([{"class":"trusted_time","stable_id":"time","content":"now"},{"class":"active_goal","stable_id":"goal","content":"task"}])) )];
    let p=vllm_profile(&temp);let mut plain=LlamaCppServerAdapter::new(p.clone()).unwrap();plain.enable_exact_token_cache(cache.clone());
    let server=serve_json_response(&temp,200,json!({"count":37}));
    assert_eq!(plain.count_input_tokens(&req,&mut ||false).unwrap(),37);server.join().unwrap();
    let mut stable=LlamaCppServerAdapter::new(p.clone()).unwrap();stable.enable_exact_token_cache(cache.clone());stable.enable_stable_platform_prefix();
    assert!(stable.count_input_tokens(&req,&mut ||false).is_err(),"other projection cannot inherit an exact count");
    std::fs::remove_file(temp.path().join("inference.sock")).unwrap();
    let server=serve_json_response(&temp,200,json!({"count":41}));
    assert_eq!(stable.count_input_tokens(&req,&mut ||false).unwrap(),41);let wire=server.join().unwrap();
    let system=wire["messages"][0]["content"].as_str().unwrap();assert!(system.find("task").unwrap()<system.find("now").unwrap());
    for _ in 0..5 {req.request_id=MessageId::new();assert_eq!(stable.count_input_tokens(&req,&mut ||false).unwrap(),41);}
    assert_eq!(plain.count_input_tokens(&req,&mut ||false).unwrap(),37);
    let mut changed=req.clone();changed.max_output_tokens=0;assert!(stable.count_input_tokens(&changed,&mut ||false).is_err());
    changed=req.clone();changed.tools[0].input_schema=json!({"type":"invalid-schema-type"});assert!(stable.count_input_tokens(&changed,&mut ||false).is_err());
    changed=req.clone();changed.messages[1].content.push(ContentPart::Text("new requirement".into()));assert!(stable.count_input_tokens(&changed,&mut ||false).is_err());
    let mut other_profile=p;other_profile.expected_system_fingerprint="other-runtime".into();let mut other=LlamaCppServerAdapter::new(other_profile).unwrap();other.enable_stable_platform_prefix();other.enable_exact_token_cache(cache.clone());assert!(other.count_input_tokens(&req,&mut ||false).is_err());
    assert!(stable.count_input_tokens(&req,&mut ||true).is_err());cache.clear();assert!(stable.count_input_tokens(&req,&mut ||false).is_err());
}

#[test]
#[ignore = "owner-authorized source-bound exact-runtime efficiency comparison"]
fn live_efficiency_request_probe() {
    let spec_path = std::env::var("LOCAL_AI_EFFICIENCY_PROBE_SPEC").expect("probe spec");
    let spec: Value = serde_json::from_slice(&std::fs::read(&spec_path).unwrap()).unwrap();
    let temp = TempDir::new().unwrap();
    let mut p = profile(&temp, true);
    p.identity = serde_json::from_value(spec["model_identity"].clone()).unwrap();
    p.socket_path = spec["socket"].as_str().unwrap().into();
    p.model_alias = spec["alias"].as_str().unwrap().into();
    p.expected_system_fingerprint = spec["fingerprint"].as_str().unwrap().into();
    p.context_size = u32::try_from(spec["context_size"].as_u64().unwrap_or(65_536)).unwrap();
    p.request_timeout = Duration::from_mins(10);
    p.control_timeout = Duration::from_secs(30);
    p.cancellation_settle_timeout = Duration::from_secs(45);
    if spec["thinking"] == false {
        p.reasoning_support = LlamaCppReasoningSupport::Disabled;
        p.reasoning_budget_support = LlamaCppReasoningBudgetSupport::Disabled;
        p.reasoning_format = LlamaCppReasoningFormat::Deepseek;
        p.chat_template_boolean_options
            .insert("preserve_thinking".into(), false);
        p.tools_enabled = false;
    } else {
        p.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
        p.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
        p.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    }
    p.parallel_tool_calls = false;
    p.chat_template_boolean_options
        .insert("enable_thinking".into(), spec["thinking"] != false);
    p.max_output_bytes = 8 * 1024 * 1024;
    p.max_reasoning_bytes = 8 * 1024 * 1024;
    let multimodal = p.identity.multimodal_enabled;
    let mut adapter = LlamaCppServerAdapter::new(p).unwrap();
    if multimodal {
        adapter
            .enable_image_input(spec["evidence_root"].as_str().unwrap().into())
            .unwrap();
    }
    adapter
        .enable_stream_journal(
            std::path::Path::new(spec["output"].as_str().unwrap()).with_extension("stream.jsonl"),
            32 * 1024 * 1024,
        )
        .unwrap();
    if spec["exact_count_reuse"] == true {
        adapter.enable_exact_token_cache(local_ai_model::LlamaCppExactTokenCache::default());
    }
    let output = spec["output"].as_str().unwrap();
    let mut rows = Vec::new();
    for case in spec["cases"].as_array().unwrap() {
        let req: ModelRequest = serde_json::from_value(case["request"].clone()).unwrap();
        let mut counts = Vec::new();
        for _ in 0..case["count_repeats"].as_u64().unwrap_or(1) {
            let started = Instant::now();
            let count = adapter.count_input_tokens(&req, &mut || false);
            counts.push(json!({"tokens": count.as_ref().ok(), "error": count.as_ref().err().map(ToString::to_string), "milliseconds": started.elapsed().as_secs_f64()*1000.0}));
        }
        let started = Instant::now();
        let response = if case["infer"] == true {
            Some(adapter.infer(&req, &mut || false))
        } else {
            None
        };
        let timings = adapter.last_telemetry().and_then(|t| t.timings).map(|t| json!({
            "cache_tokens":t.cache_tokens,"prompt_tokens":t.prompt_tokens,
            "predicted_tokens":t.predicted_tokens,"prompt_ms":t.prompt_milliseconds,"decode_ms":t.predicted_milliseconds
        }));
        rows.push(json!({"id":case["id"],"counts":counts,"inference_ms":started.elapsed().as_secs_f64()*1000.0,
            "response":response.as_ref().and_then(|r|r.as_ref().ok()),
            "error":response.as_ref().and_then(|r|r.as_ref().err()).map(ToString::to_string),"timings":timings}));
        std::fs::write(output, serde_json::to_vec_pretty(&rows).unwrap()).unwrap();
    }
    assert!(
        rows.iter().all(|r| r["error"].is_null()
            && r["counts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["error"].is_null())),
        "retain native comparison transport failures"
    );
}

#[test]
#[ignore = "owner-authorized CPU replay of an already retained native request"]
fn retained_request_count_cache_cpu_replay() {
    let path = std::env::var("LOCAL_AI_RETAINED_REQUEST_REPLAY").expect("retained request");
    let mut req: ModelRequest = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let temp = TempDir::new().unwrap();
    let mut p = profile(&temp, true);
    p.context_size = req.context_budget_tokens;
    if std::env::var("LOCAL_AI_RETAINED_REQUEST_VLLM").as_deref()==Ok("1") {p.wire_protocol=local_ai_model::LlamaCppWireProtocol::VllmOpenAiV1;}
    p.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    p.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    p.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    if std::env::var("LOCAL_AI_RETAINED_REQUEST_TOOL_PROJECTION").as_deref() == Ok("1") {
        p.chat_template_boolean_options.insert("platform_tools_before_fresh_state".into(), true);
    }
    let server = serve_json_response(&temp, 200, json!({"input_tokens": 27103,"count":27103}));
    let mut adapter = LlamaCppServerAdapter::new(p).unwrap();
    adapter.enable_exact_token_cache(local_ai_model::LlamaCppExactTokenCache::default());
    if std::env::var("LOCAL_AI_RETAINED_REQUEST_STABLE_PREFIX").as_deref() == Ok("1") {
        adapter.enable_stable_platform_prefix();
    }
    assert_eq!(
        adapter.count_input_tokens(&req, &mut || false).unwrap(),
        27103
    );
    let wire = server.join().unwrap();
    if let Some(path) = std::env::var_os("LOCAL_AI_RETAINED_REQUEST_WIRE_OUTPUT") {
        std::fs::write(path, serde_json::to_vec(&wire).unwrap()).unwrap();
    }
    let start = Instant::now();
    for _ in 0..50 {
        req.request_id = MessageId::new();
        assert_eq!(
            adapter.count_input_tokens(&req, &mut || false).unwrap(),
            27103
        );
    }
    println!(
        "cpu_cached_count_replay={}",
        json!({"repeats":50,"elapsed_ms":start.elapsed().as_secs_f64()*1000.0,"real_model_inference":false,"count_value_is_fixture":true})
    );
}

#[test]
fn closed_operation_union_exposes_xml_parameters_without_weakening_validation() {
    for keyword in ["oneOf", "anyOf"] {
        let temp = TempDir::new().expect("tempdir");
        let schema = json!({
            keyword: [
                {"type":"object", "properties":{
                    "operation":{"const":"new"},
                    "files":{"type":"array","minItems":1,"items":{"type":"object"}},
                    "after_success_step_status":{"type":"string","enum":["implemented"]}
                }, "required":["operation","files"], "additionalProperties":false},
                {"type":"object", "properties":{
                    "operation":{"const":"append"}, "write_id":{"type":"string"},
                    "text":{"type":"string"},
                    "after_success_step_status":{"type":"string","enum":["implemented"]}
                }, "required":["operation","write_id","text"], "additionalProperties":false}
            ]
        });
        let definition = ToolDefinition {
            name: "file.write".into(),
            description: "Write or append files.".into(),
            input_schema: schema.clone(),
        };
        let server = serve_json_response(&temp, 200, json!({"input_tokens":37}));
        let adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
        adapter
            .count_input_tokens(&request(vec![definition]), &mut || false)
            .expect("render");
        let wire = server.join().expect("fixture");
        let projected = &wire["tools"][0]["function"]["parameters"];
        assert_eq!(projected["type"], "object");
        assert_eq!(projected["required"], json!(["operation"]));
        assert!(projected["properties"].get("files").is_some());
        assert!(projected["properties"].get("write_id").is_some());
        assert!(
            projected["properties"]
                .get("after_success_step_status")
                .is_some()
        );
        assert_eq!(projected[keyword], schema[keyword]);
        let original =
            ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default()).expect("original");
        let exposed =
            ToolSchemaValidator::compile(projected, ToolSchemaLimits::default()).expect("exposed");
        for (args, valid) in [
            (json!({"operation":"new","files":[{"path":"a.py"}]}), true),
            (
                json!({"operation":"append","write_id":"id","text":"next"}),
                true,
            ),
            (
                json!({"operation":"new","files":[{}],"after_success_step_status":"implemented"}),
                true,
            ),
            (json!({}), false),
            (
                json!({"operation":"new","write_id":"id","text":"wrong branch"}),
                false,
            ),
            (
                json!({"operation":"append","write_id":"id","text":"next","files":[{}]}),
                false,
            ),
            (json!({"operation":"new","files":[]}), false),
            (
                json!({"operation":"new","files":[{}],"unknown":true}),
                false,
            ),
        ] {
            assert_eq!(original.validate(&args).is_ok(), valid, "canonical {args}");
            assert_eq!(exposed.validate(&args).is_ok(), valid, "wire {args}");
        }
    }
}

#[test]
fn empty_default_operation_keeps_update_fields_available_in_native_xml() {
    let temp = TempDir::new().expect("tempdir");
    let schema = json!({"oneOf":[
        {"type":"object","properties":{},"additionalProperties":false,"maxProperties":0},
        {"type":"object","properties":{"operation":{"type":"string","const":"read"}},
         "additionalProperties":false,"required":["operation"]},
        {"type":"object","properties":{
            "operation":{"type":"string","const":"update"},
            "ids":{"type":"array","minItems":1,"items":{"type":"integer"}},
            "status":{"type":"string","enum":["completed"]},
            "final_answer":{"type":"string"}
        },"additionalProperties":false,"required":["operation","ids","status"]}
    ]});
    let definition = ToolDefinition {
        name: "checklist".into(),
        description: "Read or update required outcomes.".into(),
        input_schema: schema.clone(),
    };
    let server = serve_json_response(&temp, 200, json!({"input_tokens":37}));
    let adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
    adapter
        .count_input_tokens(&request(vec![definition]), &mut || false)
        .expect("render");
    let wire = server.join().expect("fixture");
    let projected = &wire["tools"][0]["function"]["parameters"];
    for field in ["operation", "ids", "status", "final_answer"] {
        assert!(
            projected["properties"].get(field).is_some(),
            "XML field {field}"
        );
    }
    assert_eq!(projected["oneOf"], schema["oneOf"]);
    let original = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default()).unwrap();
    let exposed = ToolSchemaValidator::compile(projected, ToolSchemaLimits::default()).unwrap();
    for (args, valid) in [
        (json!({}), true),
        (json!({"operation":"read"}), true),
        (
            json!({"operation":"update","ids":[1],"status":"completed","final_answer":"DONE"}),
            true,
        ),
        (json!({"operation":"update","status":"completed"}), false),
        (json!({"operation":"read","ids":[1]}), false),
        (
            json!({"operation":"update","ids":[],"status":"completed"}),
            false,
        ),
        (
            json!({"operation":"update","ids":[1],"status":"completed","unknown":true}),
            false,
        ),
    ] {
        assert_eq!(original.validate(&args).is_ok(), valid, "canonical {args}");
        assert_eq!(exposed.validate(&args).is_ok(), valid, "wire {args}");
    }
}

#[test]
#[ignore = "explicit retained file.write schema transport audit; no model inference"]
fn retained_writer_schema_exposes_all_operations_on_the_wire() {
    let path = std::env::var_os("LOCAL_AI_XML_TOOL_DEFINITION").expect("retained definition");
    let definition: ToolDefinition =
        serde_json::from_slice(&std::fs::read(path).expect("read definition"))
            .expect("definition JSON");
    assert_eq!(definition.name, "file.write");
    let temp = TempDir::new().expect("tempdir");
    let server = serve_json_response(&temp, 200, json!({"input_tokens":37}));
    let adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
    adapter
        .count_input_tokens(&request(vec![definition.clone()]), &mut || false)
        .expect("render");
    let wire = server.join().expect("fixture");
    let parameters = &wire["tools"][0]["function"]["parameters"];
    assert_eq!(parameters["oneOf"], definition.input_schema["oneOf"]);
    let original =
        ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
            .expect("original");
    let projected =
        ToolSchemaValidator::compile(parameters, ToolSchemaLimits::default()).expect("projected");
    let id = "01a0ff4c-7efc-7ed0-bf57-9bfa933a4d6c";
    let mut arguments = vec![
        json!({"operation":"new","files":[{"path":"a.py","text":"α\n","complete":true}]}),
        json!({"operation":"append","write_id":id,"offset":3,"text":"β\n","complete":false}),
        json!({"operation":"inspect","write_id":id,"staged":true,"offset":0,"limit_bytes":8192}),
    ];
    for operation in ["finish", "replace", "skip", "rebase"] {
        arguments.push(json!({"operation":operation,"write_id":id}));
    }
    for mut args in arguments {
        assert!(original.validate(&args).is_ok(), "canonical {args}");
        assert!(projected.validate(&args).is_ok(), "projected {args}");
        args["after_success_step_status"] = json!("implemented");
        assert!(original.validate(&args).is_ok(), "canonical status {args}");
        assert!(projected.validate(&args).is_ok(), "projected status {args}");
        args["unknown"] = json!(true);
        assert!(original.validate(&args).is_err());
        assert!(projected.validate(&args).is_err());
    }
    assert!(original.validate(&json!({})).is_err());
    assert!(projected.validate(&json!({})).is_err());
    let path = std::env::var_os("LOCAL_AI_XML_TOOL_WIRE_EVIDENCE").expect("wire evidence path");
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .expect("unique evidence");
    file.write_all(&serde_json::to_vec_pretty(&wire).expect("wire JSON"))
        .expect("retain wire");
}

#[test]
fn structured_output_constraint_reaches_token_count_and_generation_requests() {
    let schema = structured_output_schema();

    let count_temp = TempDir::new().expect("token-count tempdir");
    let count_server = serve_json_response(&count_temp, 200, json!({"input_tokens": 41}));
    let count_adapter =
        LlamaCppServerAdapter::new(profile(&count_temp, false)).expect("count adapter");
    let mut constrained = request(Vec::new());
    constrained.output_constraint = Some(ModelOutputConstraint {
        json_schema: schema.clone(),
    });
    assert_eq!(
        count_adapter
            .count_input_tokens(&constrained, &mut || false)
            .expect("structured token count"),
        41
    );
    let count_wire = count_server.join().expect("token-count fixture server");
    assert_eq!(count_wire["response_format"]["type"], "json_object");
    assert_eq!(count_wire["response_format"]["schema"], schema);

    let infer_temp = TempDir::new().expect("inference tempdir");
    let (usage, timings) = final_metrics(21, 8);
    let infer_server = serve_events(
        &infer_temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": "{\"status\":\"passed\",\"attempts\":1}"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut infer_adapter =
        LlamaCppServerAdapter::new(profile(&infer_temp, false)).expect("inference adapter");
    infer_adapter
        .infer(&constrained, &mut || false)
        .expect("structured inference");
    let infer_wire = infer_server.join().expect("inference fixture server");
    assert_eq!(infer_wire["response_format"]["type"], "json_object");
    assert_eq!(infer_wire["response_format"]["schema"], schema);
}

#[test]
fn large_bounded_output_grammar_preserves_exact_schema_and_reasoning() {
    let schema = json!({
        "type":"object", "additionalProperties":false,
        "required":["findings","decisions","uncertainties","next_action","owner_changes"],
        "properties":{
            "findings":{"type":"string","maxLength":2000},
            "decisions":{"type":"string","maxLength":1500},
            "uncertainties":{"type":"string","maxLength":1000},
            "next_action":{"type":"string","minLength":1,"maxLength":512},
            "owner_changes":{"type":"string","maxLength":1000}
        }
    });
    let temp = TempDir::new().expect("tempdir");
    let count_server = serve_json_response(&temp, 200, json!({"input_tokens": 42}));
    let mut supported = profile(&temp, false);
    supported.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    supported.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    supported.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    supported
        .chat_template_boolean_options
        .insert("enable_thinking".into(), true);
    let adapter = LlamaCppServerAdapter::new(supported.clone()).expect("adapter");
    let mut constrained = request(Vec::new());
    constrained.reasoning_effort = ReasoningEffort::High;
    constrained.max_reasoning_tokens = Some(64);
    constrained.output_constraint = Some(ModelOutputConstraint {
        json_schema: schema.clone(),
    });
    assert_eq!(
        adapter
            .count_input_tokens(&constrained, &mut || false)
            .expect("count"),
        42
    );
    let count_wire = count_server.join().expect("count fixture");
    let grammar = count_wire["grammar"].as_str().expect("factored grammar");
    assert!(count_wire.get("response_format").is_none());
    assert_eq!(count_wire["reasoning_effort"], "medium");
    assert_eq!(count_wire["reasoning_budget_tokens"], 64);
    assert_eq!(count_wire["chat_template_kwargs"]["enable_thinking"], true);
    assert!(grammar.contains("root ::= thought \"</think>\" ws summary"));
    assert_eq!(
        constrained
            .output_constraint
            .as_ref()
            .expect("constraint")
            .json_schema,
        schema
    );
    assert!(grammar.lines().count() < 100);
    std::fs::remove_file(temp.path().join("inference.sock")).expect("settled fixture socket");

    let validator =
        ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default()).expect("schema");
    let mut output = json!({"findings":"x".repeat(2000),"decisions":"", "uncertainties":"", "next_action":"Inspect implementation", "owner_changes":""});
    validator
        .validate(&output)
        .expect("original upper bound remains valid");
    let (usage, timings) = final_metrics(42, 8);
    let infer_server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":serde_json::to_string(&output).expect("JSON")}}]),
                None,
                None,
            ),
            event(
                &json!([{"index":0,"finish_reason":"stop","delta":{}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut adapter = LlamaCppServerAdapter::new(supported).expect("infer adapter");
    adapter
        .infer(&constrained, &mut || false)
        .expect("inference");
    let infer_wire = infer_server.join().expect("inference fixture");
    assert_eq!(infer_wire["grammar"], count_wire["grammar"]);
    output["findings"] = json!("x".repeat(2001));
    assert!(validator.validate(&output).is_err());
    retain_native_bounded_grammar_cases(&schema, grammar, &validator);
}

#[test]
fn zero_reasoning_bounded_output_keeps_the_final_content_grammar() {
    let temp = TempDir::new().expect("tempdir");
    let server = serve_json_response(&temp, 200, json!({"input_tokens": 42}));
    let mut supported = profile(&temp, false);
    supported.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    supported.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    supported.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    supported
        .chat_template_boolean_options
        .insert("enable_thinking".into(), true);
    let mut constrained = request(Vec::new());
    constrained.max_reasoning_tokens = Some(0);
    constrained.output_constraint = Some(ModelOutputConstraint {
        json_schema: json!({"type":"object","additionalProperties":false,
            "required":["text"],"properties":{"text":{"type":"string","maxLength":2000}}}),
    });
    LlamaCppServerAdapter::new(supported)
        .expect("adapter")
        .count_input_tokens(&constrained, &mut || false)
        .expect("count");
    let wire = server.join().expect("wire");
    assert_eq!(wire["reasoning_effort"], "none");
    assert_eq!(wire["chat_template_kwargs"]["enable_thinking"], false);
    let grammar = wire["grammar"].as_str().expect("content grammar");
    assert!(grammar.starts_with("root ::= \"{\""));
    assert!(!grammar.contains("thought"));
}

#[test]
fn sparse_summary_wire_preserves_schema_and_optional_field_boundaries() {
    let schema = json!({"type":"object","additionalProperties":false,"required":[],
    "properties":{
        "findings":{"type":"string","maxLength":2000},
        "decisions":{"type":"string","maxLength":1500},
        "uncertainties":{"type":"string","maxLength":1000},
        "next_action":{"type":"string","minLength":1,"maxLength":512},
        "owner_changes":{"type":"string","maxLength":1000}
    }});
    let temp = TempDir::new().unwrap();
    let server = serve_json_response(&temp, 200, json!({"input_tokens": 42}));
    let mut supported = profile(&temp, false);
    supported.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    supported.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    supported.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    supported
        .chat_template_boolean_options
        .insert("enable_thinking".into(), true);
    let mut constrained = request(Vec::new());
    constrained.reasoning_effort = ReasoningEffort::High;
    constrained.max_reasoning_tokens = Some(64);
    constrained.output_constraint = Some(ModelOutputConstraint {
        json_schema: schema.clone(),
    });
    LlamaCppServerAdapter::new(supported)
        .unwrap()
        .count_input_tokens(&constrained, &mut || false)
        .unwrap();
    let wire = server.join().unwrap();
    let grammar = wire["grammar"].as_str().unwrap();
    assert!(wire.get("response_format").is_none());
    assert_eq!(
        constrained.output_constraint.as_ref().unwrap().json_schema,
        schema
    );
    let validator = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default()).unwrap();
    let names = [
        "decisions",
        "findings",
        "next_action",
        "owner_changes",
        "uncertainties",
    ];
    let mut values = Vec::new();
    for mask in 0..32 {
        let mut value = json!({});
        for (index, name) in names.iter().enumerate() {
            if mask & (1 << index) != 0 {
                value[name] = json!("retained detail");
            }
        }
        assert!(validator.validate(&value).is_ok());
        values.push(value);
    }
    for (&name, maximum) in names.iter().zip([1500, 2000, 512, 1000, 1000]) {
        for length in [0, 1, maximum, maximum + 1] {
            for character in ["a", "é", "\n", "\"", "\\"] {
                values.push(json!({name:character.repeat(length)}));
            }
        }
    }
    values.extend([
        json!({"findings":null}),
        json!({"findings":3}),
        json!({"unknown":"x"}),
    ]);
    if let Some(path) = std::env::var_os("LOCAL_AI_SPARSE_GRAMMAR_EVIDENCE") {
        let mut cases = values
            .iter()
            .map(|value| {
                json!({
                    "text":format!("Preserve supported evidence. </think>\n{value}"),
                    "accepted":validator.validate(value).is_ok()
                })
            })
            .collect::<Vec<_>>();
        cases.extend(sparse_member_order_cases(&names));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        file.write_all(
            &serde_json::to_vec(&json!({"schema":schema,"grammar":grammar,"cases":cases})).unwrap(),
        )
        .unwrap();
    }
}

fn sparse_member_order_cases(names: &[&str]) -> Vec<Value> {
    fn visit(names: &[&str], order: &mut Vec<usize>, cases: &mut Vec<Value>) {
        let members = order
            .iter()
            .map(|index| format!("{}:{}", json!(names[*index]), json!("retained detail")))
            .collect::<Vec<_>>()
            .join(",");
        cases.push(json!({
            "text":format!("Preserve supported evidence. </think>\n{{{members}}}"),
            "accepted":true
        }));
        for index in 0..names.len() {
            if order.contains(&index) {
                continue;
            }
            order.push(index);
            visit(names, order, cases);
            order.pop();
        }
    }
    let mut cases = Vec::new();
    visit(names, &mut Vec::new(), &mut cases);
    assert_eq!(cases.len(), 326);
    for text in [
        r#"{"findings":"one","findings":"two"}"#,
        r#"{"next_action":"one","uncertainties":"x","next_action":"two"}"#,
    ] {
        cases.push(json!({"text":format!("Evidence. </think>\n{text}"),"accepted":false}));
    }
    cases
}

fn retain_native_bounded_grammar_cases(
    schema: &Value,
    grammar: &str,
    validator: &ToolSchemaValidator,
) {
    // Export exactly the production wire grammar and independent acceptance
    // cases for the pinned native validator, when requested by qualification.
    if let Some(path) = std::env::var_os("LOCAL_AI_BOUNDED_GRAMMAR_EVIDENCE") {
        let mut cases = Vec::new();
        for (name, minimum, maximum) in [
            ("findings", 0, 2000),
            ("decisions", 0, 1500),
            ("uncertainties", 0, 1000),
            ("next_action", 1, 512),
            ("owner_changes", 0, 1000),
        ] {
            for length in [0, minimum, maximum - 1, maximum, maximum + 1] {
                for character in ["a", "é", "\n", "\"", "\\"] {
                    let mut value = json!({"findings":"", "decisions":"", "uncertainties":"", "next_action":"x", "owner_changes":""});
                    value[name] = json!(character.repeat(length));
                    // Serialize using the same required field order as the
                    // native schema grammar, independent of map ordering.
                    let text = format!(
                        "Retain only supported findings. </think>\n{{\"findings\":{},\"decisions\":{},\"uncertainties\":{},\"next_action\":{},\"owner_changes\":{}}}",
                        value["findings"],
                        value["decisions"],
                        value["uncertainties"],
                        value["next_action"],
                        value["owner_changes"]
                    );
                    cases.push(json!({"text":text,"accepted":validator.validate(&value).is_ok(),"field":name,"length":length}));
                }
            }
        }
        let evidence = json!({"schema":schema,"grammar":grammar,"cases":cases});
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .expect("unique grammar evidence");
        file.write_all(&serde_json::to_vec(&evidence).expect("evidence JSON"))
            .expect("retain grammar");
    }
}

#[test]
fn unsafe_or_unqualified_output_constraints_fail_before_socket_access() {
    let temp = TempDir::new().expect("tempdir");
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");

    let mut invalid = request(Vec::new());
    invalid.output_constraint = Some(ModelOutputConstraint {
        json_schema: json!("not-an-object-schema"),
    });
    assert!(matches!(
        adapter.infer(&invalid, &mut || false),
        Err(LlamaCppAdapterError::InvalidOutputSchema { .. })
    ));

    let mut external = request(Vec::new());
    external.output_constraint = Some(ModelOutputConstraint {
        json_schema: json!({
            "type": "object",
            "properties": {"value": {"$ref": "https://example.com/schema.json"}}
        }),
    });
    assert!(matches!(
        adapter.infer(&external, &mut || false),
        Err(LlamaCppAdapterError::InvalidOutputSchema { .. })
    ));

    let mut mixed = request(vec![tool()]);
    mixed.output_constraint = Some(ModelOutputConstraint {
        json_schema: structured_output_schema(),
    });
    assert!(matches!(
        adapter.infer(&mixed, &mut || false),
        Err(LlamaCppAdapterError::OutputConstraintWithToolsNotQualified)
    ));
}

#[test]
fn qualified_high_reasoning_is_transmitted_and_max_is_never_silently_downgraded() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(19, 6);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "reasoning_content": "checked"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"content": "done"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut supported_profile = profile(&temp, false);
    supported_profile.reasoning_support = LlamaCppReasoningSupport::LowAndHigh;
    supported_profile.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    supported_profile
        .chat_template_boolean_options
        .insert("enable_thinking".to_owned(), true);
    let mut adapter =
        LlamaCppServerAdapter::new(supported_profile.clone()).expect("reasoning adapter");
    let mut high_request = request(Vec::new());
    high_request.reasoning_effort = ReasoningEffort::High;
    let response = adapter
        .infer(&high_request, &mut || false)
        .expect("high reasoning request");
    assert_eq!(
        response.message.reasoning_content.as_deref(),
        Some("checked")
    );
    let wire = server.join().expect("fixture server");
    assert_eq!(wire["reasoning_effort"], "high");
    assert_eq!(wire["reasoning_format"], "deepseek");
    assert_eq!(wire["chat_template_kwargs"]["enable_thinking"], true);

    supported_profile.socket_path = temp.path().join("absent.sock");
    let mut adapter =
        LlamaCppServerAdapter::new(supported_profile).expect("second reasoning adapter");
    let mut max_request = request(Vec::new());
    max_request.reasoning_effort = ReasoningEffort::Max;
    let error = adapter
        .infer(&max_request, &mut || false)
        .expect_err("unqualified max must fail before socket access");
    assert!(matches!(
        error,
        LlamaCppAdapterError::UnsupportedReasoningEffort
    ));
}

#[test]
fn qualified_low_medium_xhigh_reasoning_maps_every_semantic_level_exactly() {
    for (effort, expected) in [
        (ReasoningEffort::Low, "low"),
        (ReasoningEffort::High, "medium"),
        (ReasoningEffort::Max, "xhigh"),
    ] {
        let temp = TempDir::new().expect("tempdir");
        let (usage, timings) = final_metrics(19, 2);
        let server = serve_events(
            &temp,
            &[
                event(
                    &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": "done"}}]),
                    None,
                    None,
                ),
                event(
                    &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
                    Some(usage),
                    Some(timings),
                ),
            ],
        );
        let mut supported_profile = profile(&temp, false);
        supported_profile.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
        supported_profile.reasoning_format = LlamaCppReasoningFormat::Deepseek;
        let mut adapter = LlamaCppServerAdapter::new(supported_profile).expect("reasoning adapter");
        let mut mapped_request = request(Vec::new());
        mapped_request.reasoning_effort = effort;
        adapter
            .infer(&mapped_request, &mut || false)
            .expect("mapped reasoning request");
        let wire = server.join().expect("fixture server");
        assert_eq!(wire["reasoning_effort"], expected);
    }
}

#[test]
fn streamed_tool_arguments_are_assembled_for_controller_validation() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(20, 10);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": null}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_fixture", "type": "function", "function": {"name": "file_read", "arguments": "{\"pa"}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "th\":\"README.md\"}"}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "tool_calls", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut tool_profile = profile(&temp, true);
    tool_profile.tool_choice = local_ai_model::LlamaCppToolChoice::Required;
    let mut adapter = LlamaCppServerAdapter::new(tool_profile).expect("adapter");
    let response = adapter
        .infer(&request(vec![tool()]), &mut || false)
        .expect("tool inference");
    assert_eq!(response.finish_reason, FinishReason::ToolCalls);
    assert_eq!(response.message.tool_calls.len(), 1);
    let proposal = &response.message.tool_calls[0];
    assert!(proposal.call_id.is_v7());
    assert_eq!(proposal.name, "file_read");
    assert_eq!(proposal.arguments, json!({"path": "README.md"}));

    let wire = server.join().expect("fixture server");
    assert_eq!(wire["tools"][0]["function"]["name"], "file_read");
    assert_eq!(wire["tool_choice"], "required");
    assert_eq!(wire["parse_tool_calls"], true);
    assert_eq!(wire["parallel_tool_calls"], true);
}

#[test]
fn output_limit_preserves_one_native_incomplete_call_without_proposing_it() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(20, 10);
    let raw_arguments = "{\"content\":\"complete prefix héllo";
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": null}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_truncated", "type": "function", "function": {"name": "draft.append", "arguments": raw_arguments}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "length", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
    let response = adapter
        .infer(&request(vec![draft_append_tool()]), &mut || false)
        .expect("bounded incomplete response");
    assert_eq!(response.finish_reason, FinishReason::OutputLimit);
    assert!(response.message.tool_calls.is_empty());
    assert_eq!(response.incomplete_tool_calls.len(), 1);
    let incomplete = &response.incomplete_tool_calls[0];
    assert!(incomplete.call_id.is_v7());
    assert_eq!(incomplete.name, "draft.append");
    assert_eq!(incomplete.arguments, raw_arguments);
    assert_eq!(
        incomplete.arguments_sha256,
        Sha256Digest::hash(raw_arguments.as_bytes())
    );
    assert_eq!(
        incomplete.arguments_bytes,
        u64::try_from(raw_arguments.len()).expect("argument length")
    );
    let retained = serde_json::to_value(&response).expect("retained response");
    assert!(
        retained["incomplete_tool_calls"][0]
            .get("arguments")
            .is_none()
    );
    assert_eq!(
        retained["incomplete_tool_calls"][0]["arguments_sha256"],
        incomplete.arguments_sha256.to_string()
    );
    server.join().expect("fixture server");
}

#[test]
fn output_limit_does_not_turn_complete_or_non_eof_arguments_into_an_incomplete_call() {
    let complete_temp = TempDir::new().expect("complete tempdir");
    let (usage, timings) = final_metrics(20, 10);
    let complete_server = serve_events(
        &complete_temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_complete", "type": "function", "function": {"name": "draft.append", "arguments": "{\"content\":\"complete\"}"}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "length", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut complete_adapter =
        LlamaCppServerAdapter::new(profile(&complete_temp, true)).expect("complete adapter");
    let complete = complete_adapter
        .infer(&request(vec![draft_append_tool()]), &mut || false)
        .expect("complete length-limited call remains non-actionable");
    assert!(complete.message.tool_calls.is_empty());
    assert!(complete.incomplete_tool_calls.is_empty());
    complete_server.join().expect("complete fixture server");

    let empty_temp = TempDir::new().expect("empty tempdir");
    let (usage, timings) = final_metrics(20, 10);
    let empty_server = serve_events(
        &empty_temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_empty", "type": "function", "function": {"name": "draft.append", "arguments": ""}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "length", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut empty_adapter =
        LlamaCppServerAdapter::new(profile(&empty_temp, true)).expect("empty adapter");
    let empty = empty_adapter
        .infer(&request(vec![draft_append_tool()]), &mut || false)
        .expect("empty length-limited call remains non-actionable");
    assert!(empty.message.tool_calls.is_empty());
    assert!(empty.incomplete_tool_calls.is_empty());
    empty_server.join().expect("empty fixture server");

    let invalid_temp = TempDir::new().expect("invalid tempdir");
    let (usage, timings) = final_metrics(20, 10);
    let invalid_server = serve_events(
        &invalid_temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_invalid", "type": "function", "function": {"name": "draft.append", "arguments": "{\"content\":!}"}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "length", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut invalid_adapter =
        LlamaCppServerAdapter::new(profile(&invalid_temp, true)).expect("invalid adapter");
    assert!(matches!(
        invalid_adapter.infer(&request(vec![draft_append_tool()]), &mut || false),
        Err(LlamaCppAdapterError::InvalidGeneratedArgumentsJson { .. })
    ));
    invalid_server.join().expect("invalid fixture server");
}

#[test]
fn exact_current_turn_constraint_narrows_wire_schema_without_rewriting_history() {
    let temp = TempDir::new().expect("tempdir");
    let exact_arguments = json!({
        "program": "sha256sum",
        "arguments": ["-c", "expected.sha256"],
        "working_directory": null,
        "environment": {},
        "timeout_ms": 5000
    });
    let (usage, timings) = final_metrics(30, 20);
    let generated_arguments = serde_json::to_string(&exact_arguments).expect("arguments JSON");
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": null}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_exact", "type": "function", "function": {"name": "process.run", "arguments": generated_arguments}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "tool_calls", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let historical_call_id = MessageId::new();
    let mut constrained = request(vec![process_tool(), tool()]);
    constrained.messages.push(ModelMessage {
        role: ModelRole::Assistant,
        content: Vec::new(),
        reasoning_content: None,
        tool_calls: vec![local_ai_core::ToolCallProposal {
            call_id: historical_call_id,
            name: "process.run".to_owned(),
            arguments: json!({
                "program": "pwd",
                "arguments": [],
                "working_directory": "/tmp",
                "environment": {},
                "timeout_ms": 1000
            }),
        }],
    });
    constrained.messages.push(ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id: historical_call_id,
            result: json!({"status": "passed"}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    });
    constrained.tool_call_constraint = Some(ToolCallConstraint {
        name: "process.run".to_owned(),
        arguments: exact_arguments.clone(),
    });

    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
    let response = adapter
        .infer(&constrained, &mut || false)
        .expect("exact constrained inference");

    assert_eq!(response.message.tool_calls[0].name, "process.run");
    assert_eq!(response.message.tool_calls[0].arguments, exact_arguments);
    let wire = server.join().expect("fixture server");
    assert_eq!(wire["tools"].as_array().map(Vec::len), Some(1));
    assert_eq!(wire["tools"][0]["function"]["name"], "process.run");
    assert_eq!(
        wire["tools"][0]["function"]["parameters"]["properties"]["working_directory"]["const"],
        Value::Null
    );
    assert_eq!(
        wire["tools"][0]["function"]["parameters"]["properties"]["program"]["const"],
        "sha256sum"
    );
    assert_eq!(wire["tool_choice"], "required");
    assert_eq!(wire["parallel_tool_calls"], false);
    assert_eq!(
        wire["messages"][2]["tool_calls"][0]["function"]["arguments"],
        "{\"arguments\":[],\"environment\":{},\"program\":\"pwd\",\"timeout_ms\":1000,\"working_directory\":\"/tmp\"}"
    );
}

#[test]
fn undeclared_exact_constraint_fails_before_socket_access() {
    let temp = TempDir::new().expect("tempdir");
    let mut constrained = request(vec![tool()]);
    constrained.tool_call_constraint = Some(ToolCallConstraint {
        name: "invented.tool".to_owned(),
        arguments: json!({}),
    });
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");

    let error = adapter
        .infer(&constrained, &mut || false)
        .expect_err("undeclared constraint rejected");

    assert!(matches!(
        error,
        LlamaCppAdapterError::InvalidToolCallConstraint(ref name)
            if name == "invented.tool"
    ));
}

#[test]
fn evicted_historical_tool_replays_without_entering_current_wire_tools() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(30, 10);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": null}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_current", "type": "function", "function": {"name": "process.job.start", "arguments": "{\"path\":\"job.json\"}"}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "tool_calls", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let call_id = MessageId::new();
    let mut current = tool();
    current.name = "process.job.start".to_owned();
    let mut continued = request(vec![current]);
    continued.messages.push(ModelMessage {
        role: ModelRole::Assistant,
        content: Vec::new(),
        reasoning_content: None,
        tool_calls: vec![local_ai_core::ToolCallProposal {
            call_id,
            name: "fixture.verification_bundle".to_owned(),
            arguments: json!({"revision": 7}),
        }],
    });
    continued.messages.push(ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id,
            result: json!({"passed": true}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    });
    continued.historical_tool_names = vec!["fixture.verification_bundle".to_owned()];

    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
    let response = adapter
        .infer(&continued, &mut || false)
        .expect("history-only name replays");

    assert_eq!(response.message.tool_calls[0].name, "process.job.start");
    let wire = server.join().expect("fixture server");
    assert_eq!(wire["tools"].as_array().map(Vec::len), Some(1));
    assert_eq!(wire["tools"][0]["function"]["name"], "process.job.start");
    assert_eq!(
        wire["messages"][2]["tool_calls"][0]["function"]["name"],
        "fixture.verification_bundle"
    );
}

#[test]
fn history_only_name_never_authorizes_a_generated_call() {
    history_only_proposal_fixture(false, false);
}

#[test]
fn inactive_historical_tool_proposal_reaches_owner_recovery_without_becoming_advertised() {
    history_only_proposal_fixture(true, false);
    history_only_proposal_fixture(true, true);
}

fn history_only_proposal_fixture(recover: bool, vllm: bool) {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(20, 5);
    let serve = if vllm {serve_vllm_events} else {serve_events};
    let server = serve(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": null}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_stale", "type": "function", "function": {"name": "fixture.verification_bundle", "arguments": "{}"}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "tool_calls", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut current = request(vec![tool()]);
    let historical_call_id = MessageId::new();
    current.messages.push(ModelMessage {
        role: ModelRole::Assistant,
        content: Vec::new(),
        reasoning_content: None,
        tool_calls: vec![local_ai_core::ToolCallProposal {
            call_id: historical_call_id,
            name: "fixture.verification_bundle".to_owned(),
            arguments: json!({}),
        }],
    });
    current.messages.push(ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id: historical_call_id,
            result: json!({"passed": true}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    });
    current.historical_tool_names = vec!["fixture.verification_bundle".to_owned()];
    let mut adapter = LlamaCppServerAdapter::new(if vllm {vllm_profile(&temp)} else {profile(&temp, true)}).expect("adapter");
    if recover {adapter.enable_historical_tool_recovery();}
    let result = adapter.infer(&current, &mut || false);
    if recover {
        let response=result.expect("unexecuted proposal for owner catalog correction");
        assert_eq!(response.message.tool_calls[0].name,"fixture.verification_bundle");
        assert_eq!(response.message.tool_calls[0].arguments,json!({}));
        assert_eq!(response.finish_reason,FinishReason::ToolCalls);
    } else {
        assert!(matches!(result,Err(LlamaCppAdapterError::UndeclaredTool(ref name))
            if name=="fixture.verification_bundle"));
    }
    let wire=server.join().expect("fixture server");
    assert!(!wire["tools"].as_array().unwrap().iter().any(|t|t["function"]["name"]=="fixture.verification_bundle"));
}

#[test]
fn historical_recovery_never_admits_unseen_undeclared_names() {
    let temp=TempDir::new().unwrap();
    let events=[event(&json!([{"index":0,"delta":{"tool_calls":[{"index":0,"id":"unknown","type":"function","function":{"name":"never.offered","arguments":"{}"}}]}}]),None,None),
        event(&json!([{"index":0,"finish_reason":"tool_calls","delta":{}}]),Some(json!({"prompt_tokens":20,"completion_tokens":5})),None)];
    let server=serve_vllm_events(&temp,&events);
    let mut adapter=LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();adapter.enable_historical_tool_recovery();
    assert!(matches!(adapter.infer(&request(vec![tool()]),&mut ||false),Err(LlamaCppAdapterError::UndeclaredTool(name))if name=="never.offered"));
    server.join().unwrap();
}

#[test]
fn owner_unknown_tool_proposal_is_preserved_without_advertising_or_executing_it() {
    for vllm in [false, true] {
        let temp = TempDir::new().unwrap();
        let (usage, timings) = final_metrics(20, 5);
        let serve = if vllm { serve_vllm_events } else { serve_events };
        let server = serve(&temp, &[
            event(&json!([{"index":0,"delta":{"tool_calls":[{"index":0,"id":"unknown","type":"function",
                "function":{"name":"plan.advance","arguments":"{\"1\":\"inspect\"}"}}]}}]),None,None),
            event(&json!([{"index":0,"finish_reason":"tool_calls","delta":{}}]),Some(usage),Some(timings)),
        ]);
        let mut adapter = LlamaCppServerAdapter::new(if vllm {vllm_profile(&temp)} else {profile(&temp,true)}).unwrap();
        adapter.enable_owner_tool_proposal_recovery();
        let current = request(vec![tool()]);
        let response = adapter.infer(&current, &mut || false).unwrap();
        let call = &response.message.tool_calls[0];
        assert_eq!(call.name,"plan.advance");
        assert_eq!(call.arguments,json!({"1":"inspect"}));
        assert_eq!(response.usage.output_tokens,5);
        let call_id=call.call_id;
        let wire = server.join().unwrap();
        assert!(!wire["tools"].as_array().unwrap().iter().any(|t| t["function"]["name"]=="plan.advance"));

        // A rejected proposal/result stays replayable without entering the
        // callable schemas. It is still data, not a grant of authority.
        let mut continued=current;
        continued.messages.push(response.message);
        continued.messages.push(ModelMessage {role:ModelRole::Tool,
            content:vec![ContentPart::ToolResult {call_id,
                result:json!({"status":"failed","error_code":"tool_schema_not_loaded","recoverable":true})}],
            reasoning_content:None,tool_calls:vec![]});
        continued.historical_tool_names=vec!["plan.advance".into()];
        let replay_temp=TempDir::new().unwrap();
        let (usage,timings)=final_metrics(20,5);
        let replay=serve(&replay_temp,&[event(&json!([{"index":0,"finish_reason":"stop",
            "delta":{"content":"I will discover the available operation."}}]),Some(usage),Some(timings))]);
        let mut replay_adapter=LlamaCppServerAdapter::new(if vllm {vllm_profile(&replay_temp)} else {profile(&replay_temp,true)}).unwrap();
        assert!(replay_adapter.infer(&continued,&mut ||false).is_ok());
        let replay_wire=replay.join().unwrap();
        assert!(!replay_wire["tools"].as_array().unwrap().iter().any(|t|t["function"]["name"]=="plan.advance"));
    }
}

#[test]
fn owner_proposal_recovery_still_rejects_damaged_arguments_and_invalid_names() {
    for (name,arguments) in [("plan.advance","{"),("bad/name","{}")] {
        let temp=TempDir::new().unwrap();
        let server=serve_vllm_events(&temp,&[
            event(&json!([{"index":0,"delta":{"tool_calls":[{"index":0,"id":"unknown","type":"function",
                "function":{"name":name,"arguments":arguments}}]}}]),None,None),
            event(&json!([{"index":0,"finish_reason":"tool_calls","delta":{}}]),Some(json!({"prompt_tokens":20,"completion_tokens":5})),None),
        ]);
        let mut adapter=LlamaCppServerAdapter::new(vllm_profile(&temp)).unwrap();
        adapter.enable_owner_tool_proposal_recovery();
        let result=adapter.infer(&request(vec![tool()]),&mut ||false);
        if name=="bad/name" {assert!(matches!(result,Err(LlamaCppAdapterError::UndeclaredTool(_))));}
        else {assert!(matches!(result,Err(LlamaCppAdapterError::InvalidGeneratedArgumentsJson {..})));}
        server.join().unwrap();
    }
}

#[test]
fn malformed_historical_name_sets_fail_before_socket_access() {
    let temp = TempDir::new().expect("tempdir");
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");

    let mut invalid = request(vec![tool()]);
    invalid.historical_tool_names = vec!["bad/name".to_owned()];
    assert!(matches!(
        adapter.infer(&invalid, &mut || false),
        Err(LlamaCppAdapterError::InvalidHistoricalToolName(_))
    ));

    let mut duplicate = request(vec![tool()]);
    duplicate.historical_tool_names = vec!["old.tool".to_owned(), "old.tool".to_owned()];
    assert!(matches!(
        adapter.infer(&duplicate, &mut || false),
        Err(LlamaCppAdapterError::DuplicateHistoricalToolName(_))
    ));

    let mut oversized = request(vec![tool()]);
    oversized.historical_tool_names = (0..129).map(|index| format!("old_{index}")).collect();
    assert!(matches!(
        adapter.infer(&oversized, &mut || false),
        Err(LlamaCppAdapterError::TooManyHistoricalToolNames)
    ));

    let mut absent = request(vec![tool()]);
    absent.historical_tool_names = vec!["old.tool".to_owned()];
    assert!(matches!(
        adapter.infer(&absent, &mut || false),
        Err(LlamaCppAdapterError::HistoricalToolNameAbsent(_))
    ));

    let omitted_call_id = MessageId::new();
    let mut omitted = request(vec![tool()]);
    omitted.messages.push(ModelMessage {
        role: ModelRole::Assistant,
        content: Vec::new(),
        reasoning_content: None,
        tool_calls: vec![local_ai_core::ToolCallProposal {
            call_id: omitted_call_id,
            name: "old.tool".to_owned(),
            arguments: json!({}),
        }],
    });
    omitted.messages.push(ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id: omitted_call_id,
            result: json!({"status": "failed"}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    });
    assert!(matches!(
        adapter.infer(&omitted, &mut || false),
        Err(LlamaCppAdapterError::UndeclaredTool(ref name)) if name == "old.tool"
    ));
}

#[test]
fn schema_invalid_generated_arguments_are_returned_without_execution() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(20, 10);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": null}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"tool_calls": [{"index": 0, "id": "call_fixture", "type": "function", "function": {"name": "file_read", "arguments": "{\"path\":37}"}}]}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "tool_calls", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
    let response = adapter
        .infer(&request(vec![tool()]), &mut || false)
        .expect("semantic validation belongs to the controller");

    assert_eq!(response.message.tool_calls.len(), 1);
    assert_eq!(
        response.message.tool_calls[0].arguments,
        json!({"path": 37})
    );
    server.join().expect("fixture server");
}

#[test]
fn schema_invalid_historical_call_can_be_returned_with_a_failed_result() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(25, 4);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": "retry accepted"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let call_id = MessageId::new();
    let mut continued = request(vec![tool()]);
    continued.messages.push(ModelMessage {
        role: ModelRole::Assistant,
        content: Vec::new(),
        reasoning_content: None,
        tool_calls: vec![local_ai_core::ToolCallProposal {
            call_id,
            name: "file_read".to_owned(),
            arguments: json!({"path": 37}),
        }],
    });
    continued.messages.push(ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id,
            result: json!({
                "status": "failed",
                "error_code": "invalid_tool_arguments",
                "recoverable": true
            }),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    });
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
    let response = adapter
        .infer(&continued, &mut || false)
        .expect("failed call remains valid non-executable conversation history");

    assert_eq!(
        response.message.content,
        [ContentPart::Text("retry accepted".to_owned())]
    );
    let wire = server.join().expect("fixture server");
    assert_eq!(
        wire["messages"][2]["tool_calls"][0]["function"]["arguments"],
        "{\"path\":37}"
    );
    assert_eq!(wire["messages"][3]["role"], "tool");
}

#[test]
fn invalid_schema_fails_before_socket_access() {
    let temp = TempDir::new().expect("tempdir");
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, true)).expect("adapter");
    let invalid = ToolDefinition {
        name: "bad".to_owned(),
        description: String::new(),
        input_schema: json!({"$ref": "https://example.com/schema.json"}),
    };
    let error = adapter
        .infer(&request(vec![invalid]), &mut || false)
        .expect_err("external schema reference rejected");
    assert!(matches!(
        error,
        LlamaCppAdapterError::InvalidToolSchema { .. }
    ));
}

#[test]
fn cancellation_is_bounded_and_not_retried() {
    let temp = TempDir::new().expect("tempdir");
    let listener = UnixListener::bind(temp.path().join("inference.sock")).expect("bind fixture");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept fixture request");
        let _request = read_request(&mut stream);
        thread::sleep(Duration::from_millis(150));
        drop(stream);
        serve_session_cleanup(&listener);
    });
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, false)).expect("adapter");
    let mut polls = 0_u8;
    let error = adapter
        .infer(&request(Vec::new()), &mut || {
            polls = polls.saturating_add(1);
            polls >= 4
        })
        .expect_err("request cancelled");
    assert!(matches!(
        error,
        LlamaCppAdapterError::Transport(UnixSseError::Cancelled)
    ));
    assert!(adapter.last_telemetry().is_none());
    server.join().expect("fixture server");
}

#[test]
#[ignore = "explicit 10,000-turn resident llama.cpp adapter stress"]
fn ten_thousand_typed_resident_adapter_turns() {
    const TURNS: usize = 10_000;
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(19, 5);
    let events = vec![
        event(
            &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": null}}]),
            None,
            None,
        ),
        event(
            &json!([{"index": 0, "finish_reason": null, "delta": {"content": "LOCAL_MODEL_OK"}}]),
            None,
            None,
        ),
        event(
            &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
            Some(usage),
            Some(timings),
        ),
    ];
    let response = encode_response(&events);
    let listener = UnixListener::bind(temp.path().join("inference.sock")).expect("bind fixture");
    let server = thread::spawn(move || {
        for _ in 0..TURNS {
            let (mut stream, _) = listener.accept().expect("accept fixture request");
            let _request = read_request(&mut stream);
            stream.write_all(&response).expect("write fixture response");
            drop(stream);
            serve_session_cleanup(&listener);
        }
    });
    let mut adapter = LlamaCppServerAdapter::new(profile(&temp, false)).expect("adapter");
    for _ in 0..TURNS {
        let response = adapter
            .infer(&request(Vec::new()), &mut || false)
            .expect("stress inference");
        assert_eq!(response.finish_reason, FinishReason::Stop);
        assert_eq!(
            response.message.content,
            [ContentPart::Text("LOCAL_MODEL_OK".to_owned())]
        );
    }
    server.join().expect("fixture server");
}

fn vision_request(temp: &TempDir) -> (ModelRequest, Sha256Digest) {
    use base64::Engine as _;
    let png = base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a1ZkAAAAASUVORK5CYII=").unwrap();
    let evidence = local_ai_store::EvidenceStore::open(temp.path().join("evidence")).unwrap();
    let digest = evidence.put_bytes(&png).unwrap().sha256;
    let mut req = request(Vec::new());
    req.historical_tool_names = vec!["browser_capture".into()];
    let call_id = MessageId::new();
    req.messages.push(ModelMessage {
        role: ModelRole::Assistant,
        content: vec![ContentPart::Text(String::new())],
        reasoning_content: None,
        tool_calls: vec![local_ai_core::ToolCallProposal {
            call_id,
            name: "browser_capture".into(),
            arguments: json!({}),
        }],
    });
    req.messages.push(ModelMessage {
        role:ModelRole::Tool,
        content:vec![ContentPart::ToolResult {call_id, result:json!({"status":"passed","output":{"snapshot":{"screenshot_sha256":digest,"screenshot_evidence_sha256":digest,"screenshot_bytes":png.len()}}})}],
        reasoning_content:None, tool_calls:Vec::new(),
    });
    (req, digest)
}

#[test]
fn vision_captured_receipt_survives_generation_and_live_vllm_summary() {
    let temp = TempDir::new().unwrap();
    let (mut parent, _) = vision_request(&temp);
    let ContentPart::ToolResult { result, .. } = &mut parent.messages[3].content[0] else {
        panic!("fixture tool receipt");
    };
    result["status"] = json!("captured");
    parent.summary_reserve_tokens = 32;
    let listener = UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let server = thread::spawn(move || {
        let mut wires = Vec::new();
        for index in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            wires.push(read_request(&mut stream));
            if index == 1 {
                let body = json!({"count":120}).to_string();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
            } else {
                let content = if index == 0 { "SEEN" } else { r#"{"topic":"Vision","body":"Verified screenshot."}"# };
                stream.write_all(&encode_response(&vllm_events(content))).unwrap();
            }
        }
        wires
    });
    let mut p = vllm_profile(&temp);
    p.identity.multimodal_enabled = true;
    let mut adapter = LlamaCppServerAdapter::new(p).unwrap();
    adapter.enable_image_input(temp.path().join("evidence")).unwrap();
    let response = adapter.infer(&parent, &mut || false).unwrap();
    let mut summary = parent.clone();
    summary.request_id = MessageId::new();
    summary.messages.push(response.message);
    summary.messages.push(ModelMessage {role:ModelRole::User,
        content:vec![ContentPart::Text("Summarize the verified visual observation.".into())],
        reasoning_content:None,tool_calls:vec![]});
    summary.output_constraint = Some(ModelOutputConstraint {json_schema:json!({
        "type":"object","properties":{"topic":{"type":"string"},"body":{"type":"string"}},
        "required":["topic","body"],"additionalProperties":false})});
    assert_eq!(adapter.preflight_context_summary(&summary,&mut ||false).unwrap().unwrap().input_tokens,120);
    adapter.infer_context_summary(&summary,&mut ||false).unwrap();
    let wires=server.join().unwrap();
    for wire in &wires {
        assert!(wire["messages"].as_array().unwrap().iter().any(|m|
            m["content"].as_array().is_some_and(|parts| parts.iter().any(|part|
                part["image_url"]["url"].as_str().is_some_and(|url|url.starts_with("data:image/png;base64,iVBOR"))))));
    }
    assert_eq!(wires[1]["messages"],wires[2]["messages"]);
    assert_eq!(wires[2]["tool_choice"],"none");
}

#[test]
fn vision_browser_receipt_delivers_verified_image_to_exact_token_counter() {
    let temp = TempDir::new().unwrap();
    let (req, digest) = vision_request(&temp);
    let server = serve_json_response(&temp, 200, json!({"input_tokens":100}));
    let mut p = profile(&temp, true);
    p.identity.multimodal_enabled = true;
    let mut adapter = LlamaCppServerAdapter::new(p).unwrap();
    adapter.enable_exact_token_cache(local_ai_model::LlamaCppExactTokenCache::default());
    adapter
        .enable_image_input(temp.path().join("evidence"))
        .unwrap();
    assert_eq!(
        adapter.count_input_tokens(&req, &mut || false).unwrap(),
        100
    );
    let wire = server.join().unwrap();
    let messages = wire["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 5);
    assert_eq!(messages[3]["role"], "tool");
    assert_eq!(messages[4]["role"], "user");
    assert!(
        messages[4]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&digest.to_string())
    );
    assert!(
        messages[4]["content"][1]["image_url"]["url"]
            .as_str()
            .unwrap()
            .starts_with("data:image/png;base64,iVBOR")
    );
    // An identical ToolResult can still point to changed external evidence.
    // The validated text fast path must never bypass image authentication.
    let store = local_ai_store::EvidenceStore::open(temp.path().join("evidence")).unwrap();
    std::fs::write(store.verify(digest).unwrap().path, b"corrupt").unwrap();
    assert!(matches!(
        adapter.count_input_tokens(&req, &mut || false),
        Err(LlamaCppAdapterError::ImageEvidence(_))
    ));
}

#[test]
fn vision_browser_receipt_reaches_generation_without_breaking_tool_history() {
    let temp = TempDir::new().unwrap();
    let (req, _) = vision_request(&temp);
    let (usage, timings) = final_metrics(100, 2);
    let server = serve_events(
        &temp,
        &[
            event(
                &json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":"seen"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index":0,"finish_reason":"stop","delta":{}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut p = profile(&temp, true);
    p.identity.multimodal_enabled = true;
    let mut adapter = LlamaCppServerAdapter::new(p).unwrap();
    adapter
        .enable_image_input(temp.path().join("evidence"))
        .unwrap();
    adapter.infer(&req, &mut || false).unwrap();
    let wire = server.join().unwrap();
    assert_eq!(wire["messages"][4]["content"][1]["type"], "image_url");
}

#[test]
fn vision_missing_binding_or_corrupt_evidence_fails_before_transport() {
    let temp = TempDir::new().unwrap();
    let (req, digest) = vision_request(&temp);
    let mut p = profile(&temp, true);
    p.identity.multimodal_enabled = true;
    let mut adapter = LlamaCppServerAdapter::new(p).unwrap();
    assert!(matches!(
        adapter.count_input_tokens(&req, &mut || false),
        Err(LlamaCppAdapterError::MultimodalNotQualified)
    ));
    adapter
        .enable_image_input(temp.path().join("evidence"))
        .unwrap();
    let store = local_ai_store::EvidenceStore::open(temp.path().join("evidence")).unwrap();
    let path = store.verify(digest).unwrap().path;
    std::fs::write(path, b"corrupt").unwrap();
    assert!(matches!(
        adapter.count_input_tokens(&req, &mut || false),
        Err(LlamaCppAdapterError::ImageEvidence(_))
    ));
}

#[test]
fn vision_latest_browser_result_without_screenshot_does_not_replay_stale_image() {
    let temp = TempDir::new().unwrap();
    let (mut req, _) = vision_request(&temp);
    let mut assistant = req.messages[2].clone();
    let call_id = MessageId::new();
    assistant.tool_calls[0].call_id = call_id;
    req.messages.push(assistant);
    req.messages.push(ModelMessage {role:ModelRole::Tool,content:vec![ContentPart::ToolResult {call_id,result:json!({"status":"passed","output":{"snapshot":{"screenshot_evidence_sha256":null}}})}],reasoning_content:None,tool_calls:Vec::new()});
    let server = serve_json_response(&temp, 200, json!({"input_tokens":20}));
    let mut p = profile(&temp, true);
    p.identity.multimodal_enabled = true;
    let mut adapter = LlamaCppServerAdapter::new(p).unwrap();
    adapter
        .enable_image_input(temp.path().join("evidence"))
        .unwrap();
    adapter.count_input_tokens(&req, &mut || false).unwrap();
    assert_eq!(
        server.join().unwrap()["messages"].as_array().unwrap().len(),
        6
    );
}

#[test]
fn text_only_browser_history_remains_text_only_and_rejects_direct_images() {
    let temp = TempDir::new().unwrap();
    let (mut req, digest) = vision_request(&temp);
    let server = serve_json_response(&temp, 200, json!({"input_tokens":20}));
    let adapter = LlamaCppServerAdapter::new(profile(&temp, true)).unwrap();
    adapter.count_input_tokens(&req, &mut || false).unwrap();
    assert_eq!(
        server.join().unwrap()["messages"].as_array().unwrap().len(),
        4
    );
    req.messages[1].content.push(ContentPart::Image {
        evidence_sha256: digest,
        media_type: "image/png".into(),
    });
    assert!(matches!(
        adapter.count_input_tokens(&req, &mut || false),
        Err(LlamaCppAdapterError::MultimodalNotQualified)
    ));
}

#[test]
fn v2_families_reach_native_xml_wire_and_keep_branch_validation() {
    let temp = TempDir::new().unwrap();
    let native = vec![
        ToolDefinition {
            name: "file.read".into(),
            description: "read".into(),
            input_schema: json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        },
        ToolDefinition {
            name: "file.write".into(),
            description: "write".into(),
            input_schema: json!({"oneOf":[{"type":"object","properties":{"operation":{"const":"new"},"files":{"type":"array","minItems":1}},"required":["operation","files"],"additionalProperties":false},{"type":"object","properties":{"operation":{"const":"append"},"text":{"type":"string"}},"required":["operation","text"],"additionalProperties":false}]}),
        },
    ];
    let public = local_ai_core::tool_interface::project(&native).unwrap();
    let canonical = public[0].input_schema.clone();
    let server = serve_json_response(&temp, 200, json!({"input_tokens":37}));
    let adapter = LlamaCppServerAdapter::new(profile(&temp, true)).unwrap();
    adapter
        .count_input_tokens(&request(public), &mut || false)
        .unwrap();
    let wire = server.join().unwrap();
    assert_eq!(wire["tools"][0]["function"]["name"], "file");
    let parameters = &wire["tools"][0]["function"]["parameters"];
    assert_eq!(parameters["required"], json!(["action"]));
    assert!(parameters["properties"].get("path").is_some());
    assert!(parameters["properties"].get("files").is_some());
    for args in [
        json!({"action":"read","path":"task.md"}),
        json!({"action":"write","operation":"append","text":"next"}),
    ] {
        ToolSchemaValidator::compile(parameters, ToolSchemaLimits::default())
            .unwrap()
            .validate(&args)
            .unwrap();
    }
    let invalid = json!({"action":"read","operation":"append","text":"wrong branch"});
    assert!(
        ToolSchemaValidator::compile(parameters, ToolSchemaLimits::default())
            .unwrap()
            .validate(&invalid)
            .is_err()
    );
    assert_eq!(parameters["oneOf"], canonical["oneOf"]);
}

#[test]
fn strata_structured_count_uses_json_schema_instead_of_gbnf() {
    let temp = TempDir::new().unwrap();
    let server = serve_json_response(&temp, 200, json!({"input_tokens": 41}));
    let mut p = profile(&temp, false);
    p.wire_protocol = local_ai_model::LlamaCppWireProtocol::StrataHeldContextV1;
    let mut constrained = request(Vec::new());
    let schema = json!({"type":"object","required":["body"],"properties":{"body":{"type":"string","maxLength":2000}}});
    constrained.output_constraint = Some(ModelOutputConstraint {json_schema: schema.clone()});
    assert_eq!(LlamaCppServerAdapter::new(p).unwrap().count_input_tokens(&constrained, &mut || false).unwrap(), 41);
    let wire = server.join().unwrap();
    assert!(wire.get("grammar").is_none());
    assert_eq!(wire["response_format"]["type"], "json_schema");
    assert_eq!(wire["response_format"]["json_schema"]["schema"], schema);
}

#[test]
fn nested_inference_preserves_parent_summary_binding_without_replaying_parent() {
    nested_parent_fixture(false);
}

#[test]
fn failed_parent_restore_cannot_certify_a_summary() {
    nested_parent_fixture(true);
}

fn nested_parent_fixture(restore_fails: bool) {
    let temp = TempDir::new().unwrap();
    let listener = UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let worker = thread::spawn(move || {
        let mut controls = Vec::new();
        for step in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let wire = read_request(&mut stream);
            assert_eq!(wire["messages"][1]["content"], if step==0 { "Run the fixture." } else { "Different child research context" });
            let (usage,timings) = final_metrics(100,2);
            let mut events=[
                event(&json!([{"index":0,"finish_reason":null,"delta":{"role":"assistant","content":"OK"}}]),None,None),
                event(&json!([{"index":0,"finish_reason":"stop","delta":{}}]),Some(usage),Some(timings)),
            ];
            if step==1 { for event in &mut events { event["id"]=json!("chatcmpl-child"); } }
            stream.write_all(&encode_response(&events)).unwrap(); drop(stream);
            serve_session_cleanup(&listener);
            let (mut stream, _) = listener.accept().unwrap();
            let wire=read_request(&mut stream); controls.push(wire);
            let body=json!({"success": !(step==1 && restore_fails),"continuation":{"version":1,"parent_id":"chatcmpl-fixture","snapshot_bytes":500,"cached_tokens":102}}).to_string();
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
        }
        if !restore_fails {
            let (mut stream, _) = listener.accept().unwrap();
            let wire=read_request(&mut stream); controls.push(wire);
            let body=json!({"success":true,"continuation":{"version":1,"parent_id":"chatcmpl-fixture","input_tokens":120}}).to_string();
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
        }
        controls
    });
    let mut adapter=LlamaCppServerAdapter::new(profile(&temp,false)).unwrap();
    let mut parent=request(vec![]); parent.summary_reserve_tokens=32;
    let parent_response=adapter.infer(&parent,&mut || false).unwrap();
    let snapshot=adapter.preserve_parent_context(&mut || false).unwrap().unwrap();
    assert_eq!(snapshot.receipt()["continuation"]["snapshot_bytes"],500);
    let mut child=request(vec![]);
    child.messages[1].content=vec![ContentPart::Text("Different child research context".into())];
    adapter.infer(&child,&mut || false).unwrap();
    assert!(adapter.working_telemetry(parent.request_id).is_none());
    assert!(adapter.working_telemetry(child.request_id).is_some());
    let mut summary=parent.clone(); summary.request_id=MessageId::new(); summary.summary_reserve_tokens=0;
    summary.output_constraint=Some(ModelOutputConstraint { json_schema:json!({"type":"object","properties":{"topic":{"type":"string"},"body":{"type":"string"}},"required":["topic","body"],"additionalProperties":false}) });
    summary.messages.push(parent_response.message);
    summary.messages.push(ModelMessage {role:ModelRole::User,content:vec![ContentPart::Text("Summarize the parent and settled research result".into())],reasoning_content:None,tool_calls:vec![]});
    assert!(matches!(adapter.preflight_context_summary(&summary,&mut || false),Err(LlamaCppAdapterError::ContextContinuation(_))));
    let restored=adapter.restore_parent_context(snapshot,&mut || false);
    if restore_fails {
        assert!(restored.is_err());
        assert!(matches!(adapter.preflight_context_summary(&summary,&mut || false),Err(LlamaCppAdapterError::ContextContinuation(_))));
    } else {
        restored.unwrap();
        assert!(adapter.working_telemetry(parent.request_id).is_some());
        assert!(adapter.working_telemetry(child.request_id).is_none());
        assert_eq!(adapter.last_telemetry().unwrap().completion_id,"chatcmpl-fixture");
        assert_eq!(adapter.preflight_context_summary(&summary,&mut || false).unwrap().unwrap().input_tokens,120);
        summary.messages[0].content=vec![ContentPart::Text("Tampered parent".into())];
        assert!(matches!(adapter.preflight_context_summary(&summary,&mut || false),Err(LlamaCppAdapterError::ContextContinuation(_))));
    }
    let wires=worker.join().unwrap();
    assert_eq!(wires[0]["action"],"parent_preserve"); assert_eq!(wires[1]["action"],"parent_restore");
    assert!(wires.iter().all(|wire| wire["id"]=="chatcmpl-fixture"));
    assert!(wires.iter().all(|wire| wire.get("messages").is_none() || !wire.to_string().contains("Run the fixture.")));
}

fn append_system(state: Value, clock: &str) -> String {
    let items=json!([
        {"class":"active_execution_state","stable_id":"execution-state","content":state.to_string()},
        {"class":"trusted_time","stable_id":"clock","content":clock}
    ]);
    format!("contract\n[CONTROLLER_CONTEXT_V1]\n{items}\n[END_CONTROLLER_CONTEXT]\n[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n[]\n[END_UNTRUSTED_RETRIEVED_DATA]")
}

#[test]
fn append_context_preserves_prefix_current_tools_and_compaction_rebase() {
    let temp=TempDir::new().unwrap();let mut p=vllm_profile(&temp);
    p.chat_template_boolean_options.insert("platform_append_only_context".into(),true);
    let mut r=request(vec![tool()]);
    r.messages[0].content=vec![ContentPart::Text(append_system(json!({"step":"pending","obsolete":"old"}),"t1"))];
    let server=serve_vllm_events(&temp,&vllm_events("first"));
    let mut adapter=LlamaCppServerAdapter::new(p.clone()).unwrap();adapter.enable_stable_platform_prefix();
    let first=adapter.infer(&r,&mut||false).unwrap();let wire1=server.join().unwrap();
    let journal=temp.path().join("append-context").join(format!("{}.json",r.session_id));
    assert!(journal.exists());
    std::fs::remove_file(temp.path().join("inference.sock")).unwrap();
    r.request_id=MessageId::new();r.messages.push(first.message);
    r.messages.push(ModelMessage{role:ModelRole::User,content:vec![ContentPart::Text("continue".into())],reasoning_content:None,tool_calls:vec![]});
    r.tools=vec![process_tool()];
    r.messages[0].content=vec![ContentPart::Text(append_system(json!({"step":"resolved"}),"t2"))];
    let server=serve_vllm_events(&temp,&vllm_events("second"));
    // A new adapter proves the projection survives normal reconstruction.
    let mut adapter=LlamaCppServerAdapter::new(p.clone()).unwrap();adapter.enable_stable_platform_prefix();
    adapter.infer(&r,&mut||false).unwrap();let wire2=server.join().unwrap();
    let a=wire1["messages"].as_array().unwrap();let b=wire2["messages"].as_array().unwrap();
    assert!(b.starts_with(a));assert_eq!(wire2["tools"][0]["function"]["name"],r.tools[0].name);
    let delta=b.last().unwrap()["content"].as_str().unwrap();
    let delta:Value=serde_json::from_str(delta.strip_prefix("[PLATFORM_STATE_UPDATE_V1]\n").unwrap().strip_suffix("\n[END_PLATFORM_STATE_UPDATE]").unwrap()).unwrap();
    assert_eq!(delta["upsert_items"].as_array().unwrap().len(), 2);
    assert_eq!(delta["removed_tool_names"],json!([tool().name]));
    // An identical retry must not append a duplicate frame.
    std::fs::remove_file(temp.path().join("inference.sock")).unwrap();
    let server=serve_vllm_events(&temp,&vllm_events("retry"));
    adapter.infer(&r,&mut||false).unwrap();let retry=server.join().unwrap();assert_eq!(retry["messages"],wire2["messages"]);
    // Compaction changes the retained history and consolidates the latest state.
    std::fs::remove_file(temp.path().join("inference.sock")).unwrap();r.messages.truncate(2);
    r.messages[1].content=vec![ContentPart::Text("compacted current history".into())];
    let server=serve_vllm_events(&temp,&vllm_events("rebased"));
    adapter.infer(&r,&mut||false).unwrap();let rebased=server.join().unwrap();
    assert_eq!(rebased["messages"].as_array().unwrap().len(),3);
    assert!(!rebased["messages"].to_string().contains("obsolete"));
    assert!(!rebased["messages"].to_string().contains("t1"));
}

#[test]
fn append_context_count_preview_is_pure_and_corrupt_journal_does_not_reset_silently() {
    let temp=TempDir::new().unwrap();let mut p=vllm_profile(&temp);
    p.chat_template_boolean_options.insert("platform_append_only_context".into(),true);
    let mut r=request(vec![]);r.messages[0].content=vec![ContentPart::Text(append_system(json!({"file":{"details":[]}}),"t1"))];
    let server=serve_json_response(&temp,200,json!({"count":123}));
    let mut adapter=LlamaCppServerAdapter::new(p.clone()).unwrap();adapter.enable_stable_platform_prefix();
    assert_eq!(adapter.count_input_tokens(&r,&mut||false).unwrap(),123);let counted=server.join().unwrap();
    assert!(!temp.path().join("append-context").exists());
    std::fs::remove_file(temp.path().join("inference.sock")).unwrap();
    let server=serve_vllm_events(&temp,&vllm_events("done"));
    adapter.infer(&r,&mut||false).unwrap();let inferred=server.join().unwrap();
    assert_eq!(counted["messages"],inferred["messages"]);
    let journal=temp.path().join("append-context").join(format!("{}.json",r.session_id));
    std::fs::write(journal,b"incomplete").unwrap();
    assert!(adapter.count_input_tokens(&r,&mut||false).is_err());
}

#[test]
fn upstream_chat_reasoning_budget_uses_its_supported_thinking_field() {
    let temp = TempDir::new().expect("tempdir");
    let (usage, timings) = final_metrics(19, 2);
    let server = serve_upstream_budget_events(
        &temp,
        &[
            {
                let mut chunk=event(&json!([{"index":0,"delta":{"role":"assistant","content":null}}]),None,None);
                chunk["prompt_progress"]=json!({"total":19,"cache":0,"processed":10,"time_ms":5});
                chunk
            },
            {
                let mut chunk=event(&json!([{"index":0,"delta":{}}]),None,None);
                chunk["prompt_progress"]=json!({"total":"malformed optional telemetry"});
                chunk
            },
            event(
                &json!([{"index": 0, "finish_reason": null, "delta": {"role": "assistant", "content": "done"}}]),
                None,
                None,
            ),
            event(
                &json!([{"index": 0, "finish_reason": "stop", "delta": {}}]),
                Some(usage),
                Some(timings),
            ),
        ],
    );
    let mut supported = profile(&temp, false);
    supported.reasoning_support = LlamaCppReasoningSupport::LowMediumAndXHigh;
    supported.reasoning_budget_support = LlamaCppReasoningBudgetSupport::PerRequest;
    supported.reasoning_format = LlamaCppReasoningFormat::Deepseek;
    supported
        .chat_template_boolean_options
        .insert("enable_thinking".to_owned(), true);
    supported.wire_protocol = local_ai_model::LlamaCppWireProtocol::LlamaCppOpenAiV1;
    let mut adapter = LlamaCppServerAdapter::new(supported).expect("reasoning adapter");
    let mut bounded = request(Vec::new());
    bounded.reasoning_effort = ReasoningEffort::High;
    bounded.max_reasoning_tokens = Some(64);
    adapter
        .infer(&bounded, &mut || false)
        .expect("bounded reasoning request");
    let wire = server.join().expect("fixture server");
    assert_eq!(wire["return_progress"],true);
    assert_eq!(wire["thinking_budget_tokens"],64);
    assert!(wire.get("reasoning_budget_tokens").is_none());
    assert_eq!(wire["reasoning_effort"], "medium");
    assert_eq!(wire["chat_template_kwargs"]["enable_thinking"], true);
}


fn serve_upstream_budget_events(temp: &TempDir, events: &[Value]) -> thread::JoinHandle<Value> {
    let listener=UnixListener::bind(temp.path().join("inference.sock")).unwrap();
    let response=encode_response(events);
    thread::spawn(move || {
        let (mut stream,_)=listener.accept().unwrap();
        let request=read_request(&mut stream);
        stream.write_all(&response).unwrap();drop(stream);
        let (mut slots,_)=listener.accept().unwrap();
        assert!(read_headers(&mut slots).starts_with("GET /slots?fail_on_no_slot=1 "));
        slots.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]").unwrap();
        request
    })
}

#[test]
fn partial_live_observer_reuses_stream_model_and_choice_guards() {
 let temp=TempDir::new().unwrap();let profile=profile(&temp,true);
 let mut observer=local_ai_model::LlamaCppLiveObservation::new(&profile);
 let event=json!({"id":"completion","model":profile.model_alias,"system_fingerprint":profile.expected_system_fingerprint,"choices":[{"index":0,"delta":{"content":"actual partial"}}]}).to_string();
 observer.consume_event(&event).unwrap();assert_eq!(observer.snapshot()["content"],"actual partial");assert_eq!(observer.snapshot()["finished"],false);assert!(observer.snapshot()["counters"]["decoded"].is_null());
 let mut foreign:Value=serde_json::from_str(&event).unwrap();foreign["model"]=json!("foreign");assert!(observer.consume_event(&foreign.to_string()).is_err());
}
