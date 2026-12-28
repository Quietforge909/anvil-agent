//! Read-only partial observation over the same validated SSE accumulator.
//! This never finishes a response, proposes a tool, or changes inference state.
use super::*;
const TEXT_BOUND: usize = 1024 * 1024;
pub struct LlamaCppLiveObservation {
    profile: LlamaCppServerProfile,
    state: StreamAccumulator,
}
impl LlamaCppLiveObservation {
    pub fn new(profile: &LlamaCppServerProfile) -> Self {
        let mut profile = profile.clone();
        profile.max_output_bytes = profile.max_output_bytes.min(TEXT_BOUND);
        profile.max_reasoning_bytes = profile.max_reasoning_bytes.min(TEXT_BOUND);
        Self {
            profile,
            state: StreamAccumulator::default(),
        }
    }
    pub fn consume_event(&mut self, event: &str) -> Result<(), LlamaCppAdapterError> {
        if event == "[DONE]" {
            return Ok(());
        }
        self.state
            .consume_chunk(&self.profile, serde_json::from_str::<StreamChunk>(event)?)
    }
    pub fn snapshot(&self) -> Value {
        let s = &self.state;
        let timings = s.timings;
        let usage = s.usage;
        let progress = s.prompt_progress;
        let preparing = s.finish.is_none() && s.content.is_empty() && s.reasoning.is_empty() && s.tool_calls.is_empty();
        let input = usage
            .map(|u| u.prompt_tokens)
            .or_else(|| timings.and_then(|t| t.cache_n.checked_add(t.prompt_n)))
            .or_else(|| progress.map(|p| p.total));
        let decoded = usage
            .map(|u| u.completion_tokens)
            .or_else(|| timings.map(|t| t.predicted_n));
        let metric = |tokens: u64, ms: f64| {
            if ms.is_finite() && ms > 0.0 {
                Some(tokens as f64 * 1000.0 / ms)
            } else {
                None
            }
        };
        let consistent = match (usage, timings) {
            (Some(u), Some(t)) => {
                t.cache_n.checked_add(t.prompt_n) == Some(u.prompt_tokens)
                    && t.predicted_n == u.completion_tokens
            }
            _ => true,
        };
        let counters = if consistent {
            json!({"input":input,"decoded":decoded,"reused":timings.map(|t|t.cache_n).or_else(||progress.map(|p|p.cache)),"rate":timings.and_then(|t|metric(t.predicted_n,t.predicted_ms)),"prefill_rate":timings.and_then(|t|metric(t.prompt_n,t.prompt_ms)).or_else(||progress.and_then(|p|metric(p.processed-p.cache,p.time_ms as f64))),"prompt_progress":if preparing {progress} else {None}})
        } else {
            Value::Null
        };
        json!({"completion_id":s.completion_id,"content":s.content,"reasoning":s.reasoning,"finished":s.finish.is_some(),"counters":counters,"usage_consistent":consistent,"tools":s.tool_calls.iter().map(|(index,t)|json!({"index":index,"provider_id":t.provider_id,"name":t.name,"arguments":t.arguments})).collect::<Vec<_>>()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> LlamaCppServerProfile {
        use local_ai_core::{EgressPolicy, InferenceMode, Locality, ModelIdentity};
        LlamaCppServerProfile {
            wire_protocol: LlamaCppWireProtocol::LlamaCpp,
            bearer_token_file: None,
            identity: ModelIdentity {
                model: "fixture/model".into(),
                model_revision: "fixture".into(),
                artifact_sha256: Sha256Digest::hash(b"fixture"),
                quantization: "Q4".into(),
                runtime: "llama.cpp".into(),
                runtime_revision: "fixture".into(),
                hardware_profile: "CPU-component".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            socket_path: std::env::temp_dir().join("fixture.sock"),
            model_alias: "fixture".into(),
            expected_system_fingerprint: "fixture-fingerprint".into(),
            context_size: 65536,
            request_timeout: Duration::from_secs(10),
            control_timeout: Duration::from_secs(10),
            cancellation_settle_timeout: Duration::from_secs(10),
            poll_interval: Duration::from_millis(10),
            transport_limits: UnixSseLimits::default(),
            tool_schema_limits: ToolSchemaLimits::default(),
            max_output_bytes: 65536,
            max_reasoning_bytes: 65536,
            max_tool_calls: 8,
            tools_enabled: true,
            tool_choice: LlamaCppToolChoice::Auto,
            parallel_tool_calls: false,
            reasoning_support: LlamaCppReasoningSupport::LowMediumAndXHigh,
            reasoning_budget_support: LlamaCppReasoningBudgetSupport::Disabled,
            reasoning_format: LlamaCppReasoningFormat::Deepseek,
            chat_template_boolean_options: BTreeMap::new(),
        }
    }
    fn event(profile: &LlamaCppServerProfile, delta: Value) -> String {
        json!({"id":"completion","model":profile.model_alias,"system_fingerprint":profile.expected_system_fingerprint,"choices":[{"index":0,"delta":delta}]}).to_string()
    }
    #[test]
    fn partial_observer_reuses_native_model_identity_and_choice_validation() {
        let profile = profile();
        let mut observer = LlamaCppLiveObservation::new(&profile);
        observer
            .consume_event(&event(
                &profile,
                json!({"content":"real text","reasoning_content":"real reasoning"}),
            ))
            .unwrap();
        let state = observer.snapshot();
        assert_eq!(state["content"], "real text");
        assert_eq!(state["reasoning"], "real reasoning");
        assert!(state["counters"]["decoded"].is_null());
        assert_eq!(state["finished"], false);
        let mut bad: Value =
            serde_json::from_str(&event(&profile, json!({"content":"foreign"}))).unwrap();
        bad["model"] = json!("another");
        assert!(observer.consume_event(&bad.to_string()).is_err());
    }
    #[test]
    fn merged_file_arguments_remain_provisional_and_counters_use_actual_timings() {
        let profile = profile();
        let mut observer = LlamaCppLiveObservation::new(&profile);
        observer.consume_event(&event(&profile,json!({"tool_calls":[{"index":0,"id":"call","type":"function","function":{"name":"file","arguments":"{\"operation\":\"write\",\"writes\":["}}]}))).unwrap();
        assert_eq!(observer.snapshot()["tools"][0]["name"], "file");
        assert_eq!(
            observer.snapshot()["tools"][0]["arguments"],
            "{\"operation\":\"write\",\"writes\":["
        );
        let final_event = json!({"id":"completion","model":profile.model_alias,"system_fingerprint":profile.expected_system_fingerprint,"choices":[],"timings":{"cache_n":800,"prompt_n":200,"predicted_n":50,"prompt_ms":100.0,"predicted_ms":1000.0}});
        observer.consume_event(&final_event.to_string()).unwrap();
        let state = observer.snapshot();
        assert_eq!(state["counters"]["input"], 1000);
        assert_eq!(state["counters"]["reused"], 800);
        assert_eq!(state["counters"]["decoded"], 50);
        assert_eq!(state["counters"]["rate"], 50.0);
        assert_eq!(state["counters"]["prefill_rate"], 2000.0);
    }
    fn progress_event(profile: &LlamaCppServerProfile, progress: Value) -> String {
        let mut value: Value = serde_json::from_str(&event(profile, json!({"role":"assistant","content":null}))).unwrap();
        value["prompt_progress"] = progress;
        value.to_string()
    }
    #[test]
    fn upstream_prefill_is_measured_separately_from_final_usage_and_output() {
        let mut profile = profile();
        profile.wire_protocol = LlamaCppWireProtocol::LlamaCppOpenAiV1;
        let mut observer = LlamaCppLiveObservation::new(&profile);
        observer.consume_event(&progress_event(&profile, json!({"total":1000,"cache":800,"processed":800,"time_ms":0}))).unwrap();
        let initial = observer.snapshot();
        assert_eq!(initial["counters"]["input"], 1000);
        assert_eq!(initial["counters"]["reused"], 800);
        assert!(initial["counters"]["decoded"].is_null());
        assert!(initial["counters"]["prefill_rate"].is_null());
        assert_eq!(initial["content"], "");
        assert_eq!(initial["reasoning"], "");
        assert_eq!(initial["tools"], json!([]));
        assert_eq!(initial["finished"], false);
        observer.consume_event(&progress_event(&profile, json!({"total":1000,"cache":800,"processed":900,"time_ms":50}))).unwrap();
        assert_eq!(observer.snapshot()["counters"]["prefill_rate"], 2000.0);
        assert_eq!(observer.snapshot()["counters"]["prompt_progress"]["processed"], 900);
        observer.consume_event(&progress_event(&profile, json!({"total":1000,"cache":800,"processed":1000,"time_ms":100}))).unwrap();
        assert_eq!(observer.snapshot()["counters"]["prompt_progress"]["processed"], 1000);
        observer.consume_event(&event(&profile, json!({"reasoning_content":"actual reasoning"}))).unwrap();
        assert!(observer.snapshot()["counters"]["prompt_progress"].is_null());
        let final_event = json!({"id":"completion","model":profile.model_alias,"system_fingerprint":profile.expected_system_fingerprint,"choices":[{"index":0,"finish_reason":"stop","delta":{}}],"usage":{"prompt_tokens":1000,"completion_tokens":50},"timings":{"cache_n":800,"prompt_n":200,"predicted_n":50,"prompt_ms":200.0,"predicted_ms":1000.0}});
        observer.consume_event(&final_event.to_string()).unwrap();
        let settled = observer.snapshot();
        assert_eq!(settled["counters"]["decoded"], 50);
        assert_eq!(settled["counters"]["prefill_rate"], 1000.0);
        assert_eq!(settled["usage_consistent"], true);
        assert_eq!(settled["finished"], true);
    }
    #[test]
    fn malformed_optional_progress_never_blocks_valid_content() {
        let mut profile = profile();
        profile.wire_protocol = LlamaCppWireProtocol::LlamaCppOpenAiV1;
        for invalid in [Value::Null, json!("bad"), json!({}), json!({"total":1000,"cache":800,"processed":700,"time_ms":2}), json!({"total":1000,"cache":0,"processed":1001,"time_ms":2}), json!({"total":0,"cache":0,"processed":0,"time_ms":0}), json!({"total":1000,"cache":0,"processed":1,"time_ms":-1}), json!({"total":70000,"cache":0,"processed":1,"time_ms":1})] {
            let mut observer = LlamaCppLiveObservation::new(&profile);
            observer.consume_event(&progress_event(&profile, invalid)).unwrap();
            assert!(observer.snapshot()["counters"]["prompt_progress"].is_null());
            observer.consume_event(&event(&profile,json!({"content":"valid answer"}))).unwrap();
            assert_eq!(observer.snapshot()["content"], "valid answer");
        }
    }
    #[test]
    fn optional_progress_cannot_regress_or_bypass_stream_identity() {
        let mut profile = profile();
        profile.wire_protocol = LlamaCppWireProtocol::LlamaCppOpenAiV1;
        let mut observer = LlamaCppLiveObservation::new(&profile);
        let progress = json!({"total":1000,"cache":100,"processed":500,"time_ms":20});
        observer.consume_event(&progress_event(&profile, progress.clone())).unwrap();
        for invalid in [json!({"total":1000,"cache":100,"processed":400,"time_ms":30}),json!({"total":1000,"cache":100,"processed":600,"time_ms":10}),json!({"total":1001,"cache":100,"processed":600,"time_ms":30}),json!({"total":1000,"cache":200,"processed":600,"time_ms":30})] {
            observer.consume_event(&progress_event(&profile, invalid)).unwrap();
            assert_eq!(observer.snapshot()["counters"]["prompt_progress"], progress);
        }
        for field in ["id","model","system_fingerprint"] {
            let mut foreign: Value = serde_json::from_str(&progress_event(&profile, progress.clone())).unwrap();
            foreign[field] = json!("foreign");
            assert!(observer.consume_event(&foreign.to_string()).is_err());
        }
    }
    #[test]
    fn optional_upstream_progress_is_ignored_for_other_provider_protocols() {
        for protocol in [LlamaCppWireProtocol::LlamaCpp,LlamaCppWireProtocol::StrataHeldContextV1,LlamaCppWireProtocol::VllmOpenAiV1] {
            let mut profile = profile();profile.wire_protocol = protocol;
            let mut observer = LlamaCppLiveObservation::new(&profile);
            observer.consume_event(&progress_event(&profile,json!({"total":1000,"cache":0,"processed":10,"time_ms":2}))).unwrap();
            assert!(observer.snapshot()["counters"]["prompt_progress"].is_null());
        }
    }

    fn text_request() -> ModelRequest {
        ModelRequest {
            request_id: MessageId::new(),session_id:local_ai_core::SessionId::new(),
            messages:vec![ModelMessage{role:ModelRole::System,content:vec![ContentPart::Text("Answer directly.".into())],reasoning_content:None,tool_calls:vec![]},ModelMessage{role:ModelRole::User,content:vec![ContentPart::Text("Run the fixture.".into())],reasoning_content:None,tool_calls:vec![]}],
            tools:vec![],historical_tool_names:vec![],tool_call_constraint:None,output_constraint:None,
            reasoning_effort:ReasoningEffort::Low,max_reasoning_tokens:None,sampling:local_ai_core::SamplingParameters::greedy(),
            summary_reserve_tokens:0,max_output_tokens:128,context_budget_tokens:4096,
        }
    }
    #[test]
    fn upstream_progress_request_changes_no_prompt_sampling_or_cache_policy() {
        let mut profile=profile();
        let request=text_request();
        let logical_identity=validated_text_request_digest(&request,false).unwrap();
        let legacy=render_request(&profile,&request,None).unwrap().body;
        assert!(legacy.get("return_progress").is_none());
        profile.wire_protocol=LlamaCppWireProtocol::LlamaCppOpenAiV1;
        let mut upstream=render_request(&profile,&request,None).unwrap().body;
        assert_eq!(upstream.as_object_mut().unwrap().remove("return_progress"),Some(json!(true)));
        assert_eq!(upstream,legacy,"Only the observation flag changes; prompt, tools, sampling and cache controls are identical");
        assert_eq!(validated_text_request_digest(&request,false).unwrap(),logical_identity,"Logical token-count identity has no telemetry field");
        for protocol in [LlamaCppWireProtocol::VllmOpenAiV1,LlamaCppWireProtocol::StrataHeldContextV1] {
            profile.wire_protocol=protocol;
            assert!(render_request(&profile,&request,None).unwrap().body.get("return_progress").is_none());
        }
    }
    #[test]
    fn completion_parser_keeps_progress_metadata_out_of_final_response() {
        let mut profile=profile();profile.wire_protocol=LlamaCppWireProtocol::LlamaCppOpenAiV1;
        let request=text_request();
        let final_event=json!({"id":"completion","model":profile.model_alias,"system_fingerprint":profile.expected_system_fingerprint,"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"actual answer"}}],"usage":{"prompt_tokens":1000,"completion_tokens":5},"timings":{"cache_n":800,"prompt_n":200,"predicted_n":5,"prompt_ms":100.0,"predicted_ms":200.0}}).to_string();
        let events=vec![progress_event(&profile,json!({"total":1000,"cache":800,"processed":800,"time_ms":0})),progress_event(&profile,json!({"total":"bad optional field"})),progress_event(&profile,json!({"total":1000,"cache":800,"processed":1000,"time_ms":100})),final_event];
        let parsed=parse_stream(&profile,&request,&HashMap::new(),&events,false,false).unwrap();
        assert_eq!(parsed.content,"actual answer");assert_eq!(parsed.reasoning,None);assert!(parsed.tool_calls.is_empty());
        assert_eq!(parsed.usage.input_tokens,1000);assert_eq!(parsed.usage.output_tokens,5);assert_eq!(parsed.finish_reason,FinishReason::Stop);
    }

}
