// Owner-authorized live component comparison on the complete accepted source.
// Synthetic transcript facts are labelled as fixtures; this is not a project run.
include!("rolling_stress_original_request.rs");
include!("rolling_stress_30_70_request.rs");

#[test]
#[ignore = "requires owned Turbo8 runtime, bounded private socket and explicit stress spec"]
fn live_rolling_reserve_comparison() {
    use local_ai_core::ToolCallConstraint;
    let spec:serde_json::Value=serde_json::from_slice(&std::fs::read(std::env::var("LOCAL_AI_ROLLING_RESERVE_STRESS_SPEC").unwrap()).unwrap()).unwrap();
    let directory=PathBuf::from(spec["output_directory"].as_str().unwrap());
    std::fs::create_dir_all(&directory).unwrap();
    let catalog=crate::cumulative_catalog::full_catalog_stress_fixture();
    let all_catalog=catalog.catalog().registrations();
    let tools=local_ai_core::tool_interface::project(&crate::platform::selected_model_tools(&catalog,&[local_ai_tools::ToolName::parse("file.read").unwrap()]).unwrap()).unwrap();
    assert_eq!(tools[0].name,"file");
    let identity:ModelIdentity=serde_json::from_value(spec["model_identity"].clone()).unwrap();
    let profile=rolling_stress_profile(&spec,&identity);
    let mut records=Vec::new();
    for arm in ["original","reserve_30_70"] {
        let mut adapter=LlamaCppServerAdapter::new(profile.clone()).unwrap();
        adapter.enable_stream_journal(directory.join(format!("{arm}-stream.jsonl")),64*1024*1024).unwrap();
        let mut previous=serde_json::Value::Null;
        for (case,lines) in [("deep-source",spec["deep_source_lines"].as_u64().unwrap_or(1200)),("owner-change-detour",spec["detour_lines"].as_u64().unwrap_or(900))] {
            let padding=(0..lines).map(|i|format!("Fixture module note {i}: reviewed the boundary, without running a test or changing any source.\n")).collect::<String>();
            let owner=if case=="deep-source" {
                "Current goal: dashboard. Preserve opaque project key cobalt57. Reset expiry is 900 seconds. Earlier command failed: no source was changed and no tests ran. Read fixtures/episode.txt and wait for its actual result."
            } else {
                "Owner correction: reset expiry is now 180 seconds, replacing 900. Temporary detour: inspect reset expiry, then return to dashboard. Keep project key cobalt57. Tests remain unrun. Read fixtures/episode.txt and wait for its actual result."
            };
            let request=ModelRequest {
                request_id:MessageId::new(),session_id:SessionId::new(),
                messages:vec![ModelMessage {role:ModelRole::System,content:vec![ContentPart::Text("This is an isolated memory and native-continuation stress fixture. Only the requested file read is authorized in this component check. Earlier transcript facts are synthetic fixture data, not external work.".into())],reasoning_content:None,tool_calls:vec![]},
                    ModelMessage {role:ModelRole::User,content:vec![ContentPart::Text(format!("Previous rolling memory: {previous}\n{padding}\n{owner}"))],reasoning_content:None,tool_calls:vec![]}],
                tools:tools.clone(),historical_tool_names:vec![],tool_call_constraint:Some(ToolCallConstraint {name:"file".into(),arguments:json!({"action":"read","path":"fixtures/episode.txt"})}),output_constraint:None,
                reasoning_effort:ReasoningEffort::High,max_reasoning_tokens:Some(1024),sampling:serde_json::from_value(spec["sampling"].clone()).unwrap(),
                max_output_tokens:9048,summary_reserve_tokens:7000,context_budget_tokens:65536,
            };
            let preflight=adapter.preflight(&request,&mut ||false).unwrap().unwrap();
            assert!(preflight.input_tokens<=32768,"frozen fixture exceeded the actual Main input ceiling");
            let response=adapter.infer(&request,&mut ||false).unwrap();
            std::fs::write(directory.join(format!("{arm}-{case}-work.json")),serde_json::to_vec_pretty(&json!({"request":request,"response":response,"preflight":preflight})).unwrap()).unwrap();
            assert_eq!(response.finish_reason,FinishReason::ToolCalls);
            assert_eq!(response.message.tool_calls.len(),1);
            let call=&response.message.tool_calls[0];
            assert_eq!(call.name,"file");assert_eq!(call.arguments["action"],"read");assert_eq!(call.arguments["path"],"fixtures/episode.txt");
            let fixture=directory.join(format!("{arm}-{case}-episode.txt"));
            std::fs::write(&fixture,"Observed opaque key azimuth41. Read completed. No source write or test was performed. Next: inspect module boundaries.\n").unwrap();
            let actual=std::fs::read_to_string(&fixture).unwrap();
            let outcome=json!({"status":"passed","output":{"path":"fixtures/episode.txt","text":actual,"sha256":Sha256Digest::hash(actual.as_bytes())}});
            let summary=if arm=="original" {original_summary_request(&request,&response,&outcome,ReasoningEffort::High)} else {frozen_30_70_summary_request(&request,&response,&outcome,ReasoningEffort::High)}.unwrap();
            let summary_preflight=adapter.preflight_context_summary(&summary,&mut ||false).unwrap().unwrap();
            let result=adapter.infer_context_summary(&summary,&mut ||false).unwrap();
            let telemetry=adapter.last_telemetry().unwrap().clone();
            std::fs::write(directory.join(format!("{arm}-{case}-summary.json")),serde_json::to_vec_pretty(&json!({"request":summary,"response":result,"preflight":summary_preflight,"telemetry":{"completion_id":telemetry.completion_id,"fingerprint":telemetry.system_fingerprint,"usage":telemetry.usage,"timings":telemetry.timings.map(|t|json!({"cached_tokens":t.cache_tokens,"new_tokens":t.prompt_tokens,"output_tokens":t.predicted_tokens,"prefill_ms":t.prompt_milliseconds,"generation_ms":t.predicted_milliseconds}))}})).unwrap()).unwrap();
            let [ContentPart::Text(text)]=result.message.content.as_slice() else {panic!("not a text summary")};
            let memory=crate::cumulative_rolling_context::RollingMemory::parse(text).unwrap();
            let counts=[("project_key",text.contains("cobalt57")),("observed_key",text.contains("azimuth41")),("goal_or_return_point",text.to_lowercase().contains("dashboard")),("expiry",text.contains(if case=="deep-source" {"900"} else {"180"}))];
            let timing=telemetry.timings.unwrap();
            assert!(timing.cache_tokens>preflight.input_tokens.saturating_sub(16),"working prefix was not retained");
            assert!(timing.prompt_tokens<1024,"summary unexpectedly reprocessed full source");
            records.push(json!({"arm":arm,"case":case,"checks":counts,"all_exact_fact_checks":counts.iter().all(|(_,ok)|*ok),"work_input_tokens":preflight.input_tokens,"summary_input_tokens":summary_preflight.input_tokens,"summary_output_tokens":result.usage.output_tokens,"summary_reasoning_cap":summary.max_reasoning_tokens,"summary_total_reserve":summary.max_output_tokens,"timings":{"cached_tokens":timing.cache_tokens,"new_tokens":timing.prompt_tokens,"output_tokens":timing.predicted_tokens,"prefill_ms":timing.prompt_milliseconds,"generation_ms":timing.predicted_milliseconds},"finish_reason":result.finish_reason,"model_identity":identity}));
            previous=serde_json::to_value(&memory).unwrap();
            // Simulate the next logical working turn with only the rolling
            // memory and fresh evidence; source history stays in retained logs.
            std::fs::write(directory.join("results.json"),serde_json::to_vec_pretty(&json!({"records":records,"catalog_registrations":all_catalog.len(),"full_catalog_sha256":catalog.receipt().catalog_sha256,"tool_interface_v2":true,"hosted_inference":false,"project_run":false,"model_candidates_rewritten":false})).unwrap()).unwrap();
        }
    }
}

fn rolling_stress_profile(spec: &serde_json::Value, identity: &ModelIdentity) -> LlamaCppServerProfile {
    use local_ai_model::{LlamaCppToolChoice,LlamaCppReasoningFormat,UnixSseLimits};
    use local_ai_core::ToolSchemaLimits;
    LlamaCppServerProfile {
        wire_protocol: local_ai_model::LlamaCppWireProtocol::LlamaCpp,
        bearer_token_file: None,
        identity:identity.clone(),socket_path:spec["socket"].as_str().unwrap().into(),
        model_alias:spec["alias"].as_str().unwrap().into(),expected_system_fingerprint:spec["fingerprint"].as_str().unwrap().into(),context_size:65536,
        request_timeout:Duration::from_secs(600),control_timeout:Duration::from_secs(30),cancellation_settle_timeout:Duration::from_secs(45),poll_interval:Duration::from_millis(25),
        transport_limits:UnixSseLimits::default(),tool_schema_limits:ToolSchemaLimits::default(),max_output_bytes:2*1024*1024,max_reasoning_bytes:2*1024*1024,max_tool_calls:1,
        tools_enabled:true,tool_choice:LlamaCppToolChoice::Required,parallel_tool_calls:false,
        reasoning_support:LlamaCppReasoningSupport::LowMediumAndXHigh,reasoning_budget_support:LlamaCppReasoningBudgetSupport::PerRequest,
        reasoning_format:LlamaCppReasoningFormat::Deepseek,chat_template_boolean_options:BTreeMap::from([("enable_thinking".into(),true),("preserve_thinking".into(),true)]),
    }
}

#[test]
#[ignore = "requires owned native tokenizer; synthetic boundary fixtures, no model generation"]
#[cfg(target_os = "linux")]
fn live_rolling_recovery_exact_token_boundaries() {
    use super::super::{CompactionWork,refresh_split_inputs,proposed_split_blocks};
    let spec:serde_json::Value=serde_json::from_slice(&std::fs::read(std::env::var("LOCAL_AI_ROLLING_RESERVE_STRESS_SPEC").unwrap()).unwrap()).unwrap();
    let directory=PathBuf::from(spec["output_directory"].as_str().unwrap());std::fs::create_dir_all(&directory).unwrap();
    let identity:ModelIdentity=serde_json::from_value(spec["model_identity"].clone()).unwrap();
    let mut counter=MainCompactionClient {
                        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
                        attachment: None,
        adapter:LlamaCppServerAdapter::new(rolling_stress_profile(&spec,&identity)).unwrap(),process_id:None,
        model_identity_sha256:Sha256Digest::hash(&serde_json::to_vec(&identity).unwrap()),runtime_evidence_sha256:Sha256Digest::hash(b"explicit-owned-tokenizer-boundary-check"),
        context_budget_tokens:65536,reasoning_effort:ReasoningEffort::High,
    };
    let temp=tempfile::tempdir().unwrap();const T0:i64=1_789_508_065_000;
    let messages=(0..32).map(|i|format!("Boundary fixture {i}: keep owner instructions, goal and original evidence.")).collect::<Vec<_>>();
    let (_config,mut platform,task_id)=seeded_compaction_platform(temp.path(),T0,&messages);
    let active=platform.memory.active_goal_plan(task_id).unwrap();let source=platform.memory.message(active.goal.source_message_id).unwrap();
    let mut work=CompactionWork {version:6,tool_interface_v2:true,
        anchor:ModelTurnConversationBinding {conversation_id:source.conversation_id,branch_id:source.branch_id,source_message_id:source.message_id},
        scope:goal_scope(&active),previous:None,messages:platform.memory.visible_message_page(source.conversation_id,source.branch_id,None,16).unwrap().messages,
        compaction_id:CompactionId::new(),published_event_id:EventId::new(),block_ids:(0..32).map(|_|CompactionBlockId::new()).collect(),platform_facts:None,semantic_messages:None};
    refresh_split_inputs(&platform.memory,&platform.evidence,&mut work).unwrap();
    let template=ModelRequest {request_id:MessageId::new(),session_id:SessionId::new(),messages:vec![],tools:vec![],historical_tool_names:vec![],tool_call_constraint:None,output_constraint:None,
        reasoning_effort:ReasoningEffort::High,max_reasoning_tokens:Some(1024),sampling:serde_json::from_value(spec["sampling"].clone()).unwrap(),max_output_tokens:7000,summary_reserve_tokens:0,context_budget_tokens:65536};
    let body="Keep opaque key cobalt57; next verify expiry, no tests have run.\n".to_owned()+&"检查过期；only fixture text, no observed actions.\n".repeat(2000);
    let complete=json!({"topic":"Owner task boundary fixture","body":body}).to_string();
    let encoded=serde_json::to_string(&body).unwrap();
    let partial=format!("{{\"topic\":\"Owner task boundary fixture\",\"body\":{}",&encoded[..encoded.len()-1]);
    let mut results=Vec::new();
    for (label,text,finish) in [("valid-oversize",complete,FinishReason::Stop),("output-limit-eof",partial,FinishReason::OutputLimit)] {
        let response=local_ai_core::ModelResponse {request_id:template.request_id,model:identity.clone(),message:ModelMessage {role:ModelRole::Assistant,content:vec![ContentPart::Text(text.clone())],reasoning_content:None,tool_calls:vec![]},
            usage:local_ai_core::TokenUsage {input_tokens:100,output_tokens:7000},finish_reason:finish,incomplete_tool_calls:vec![],retained_reasoning_sha256:None};
        let digest=platform.evidence.put_bytes(&serde_json::to_vec(&response).unwrap()).unwrap().sha256;
        let original_error=if finish==FinishReason::Stop {
            let blocks=proposed_split_blocks(&work,&text).unwrap();
            validate_rolling_memory_tokens(&mut counter,&template,&blocks,&platform.memory,task_id,32768,Some(4915),&mut ||false).unwrap_err()
        } else {"Output-limit response cannot be published as complete".into()};
        let blocks=recover_rolling_blocks(&mut counter,&template,&work,&response,digest,&platform.memory,task_id,32768,4915,None,&mut ||false).unwrap();
        validate_rolling_memory_tokens(&mut counter,&template,&blocks,&platform.memory,task_id,32768,Some(4915),&mut ||false).unwrap();
        let recovered=blocks.iter().find_map(|b|b.content.strip_prefix(crate::cumulative_rolling_context::PREFIX)).unwrap();
        let decoded=crate::cumulative_rolling_context::RollingMemory::parse(recovered).unwrap();
        assert!(body.starts_with(&decoded.body));assert!(decoded.body.contains("cobalt57"));assert!(decoded.body.len()<body.len());
        let notice=blocks.iter().find_map(|b|b.content.strip_prefix(crate::cumulative_rolling_recovery::PREFIX)).unwrap();
        let retained=crate::platform::read_retained_model_response(&platform.evidence,digest).unwrap();assert_eq!(retained.message.content,response.message.content);
        std::fs::write(directory.join(format!("{label}-recovery.json")),serde_json::to_vec_pretty(&json!({"fixture":"synthetic response boundary, not newly generated model output","original_response":response,"original_digest":digest,"original_rejection":original_error,"recovered":decoded,"notice":serde_json::from_str::<serde_json::Value>(notice).unwrap(),"exact_native_token_check_passed":true})).unwrap()).unwrap();
        results.push(json!({"case":label,"exact_native_token_check_passed":true,"original_retained":true,"incomplete_notice":true,"recovered_body_bytes":decoded.body.len()}));
    }
    assert!(crate::cumulative_rolling_recovery::eof_memory(r#"{"topic":"x","body":not_json"#).is_err());
    std::fs::write(directory.join("boundary-results.json"),serde_json::to_vec_pretty(&json!({"cases":results,"malformed_json_rejected":true,"model_generation_calls":0,"model_identity":identity,"no_original_response_rewrite":true})).unwrap()).unwrap();
}
