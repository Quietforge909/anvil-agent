use super::*;

#[test]
fn exact_visible_reuse_reduces_repeated_tool_bytes_without_losing_history_binding() {
    let body = "same observed source line\n".repeat(120);
    let mut history = Vec::new();
    for tool in ["file.read", "terminal.session.write"] {
        history.extend(source_history_pair(
            tool,
            serde_json::json!({"path":"same.rs"}),
            serde_json::json!({"status":"passed", "output":{"text":body}}),
        ));
    }
    let counter = |messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
    };
    let compiler = RoleSeparatedContextCompiler::new(counter);
    let mut request = focused_read_history_request();
    let goal = request.items.iter_mut().find(|item| item.class == ContextItemClass::ActiveGoal).unwrap();
    *goal = ContextItem::new("goal", ContextItemClass::ActiveGoal,
        "qualify exact prompt reuse", vec!["evidence:retained".into()]);
    let baseline = compiler.compile_with_complete_tool_history(request.clone(), &history).unwrap();
    let reused = compile_with_visible_tool_reuse(&compiler, request.clone(), &history, None, true).unwrap();
    assert!(reused.exact_input_tokens < baseline.exact_input_tokens);
    assert_eq!(reused.recent_tool_history_packing.as_ref().unwrap().omitted_exchange_count, 0);
    reused.clone().reduce_output_budget(reused.reserved_output_tokens).unwrap();
    let reuse_json = serde_json::to_string(&reused.messages).unwrap();
    assert!(reuse_json.contains("exact bytes already visible"));

    // A narrower prompt may omit the source exchange. In that case the
    // platform sends the full newest result instead of a dangling reference.
    let mut narrow = request;
    narrow.context_window_tokens = reused.exact_input_tokens + narrow.reserved_output_tokens - 1;
    let fallback = compile_with_visible_tool_reuse(&compiler, narrow, &history, None, false).unwrap();
    fallback.clone().reduce_output_budget(fallback.reserved_output_tokens).unwrap();
    assert!(!serde_json::to_string(&fallback.messages).unwrap().contains("exact bytes already visible"));
}

#[test]
fn stable_receipt_history_keeps_tool_result_bytes_across_appended_calls() {
    let repeated = "The same retained evidence remains available for verification. ".repeat(16);
    let mut history = Vec::new();
    for tool in ["catalog.explore", "research.notes", FILE_READ_TOOL] {
        history.extend(source_history_pair(
            tool,
            serde_json::json!({"path":"sample"}),
            serde_json::json!({"status":"passed", "output":{"text":repeated}}),
        ));
    }
    let counter = |messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
    };
    let compiler = RoleSeparatedContextCompiler::new(counter);
    let request = focused_read_history_request();
    let first = compile_visible_tool_history(&compiler, request.clone(), &history[..4], None, true, Some("stable")).unwrap();
    let next = compile_visible_tool_history(&compiler, request, &history, None, true, Some("stable")).unwrap();
    let receipts = |compiled: &CompiledRoleSeparatedContext| {
        compiled.messages.iter().filter(|message| message.role == ModelRole::Tool)
            .map(|message| serde_json::to_vec(message).unwrap()).collect::<Vec<_>>()
    };
    assert_eq!(receipts(&first), receipts(&next)[..2]);
    assert_eq!(receipts(&next).len(), 3);
    assert!(!serde_json::to_string(&next.messages).unwrap().contains("already visible in tool result"));
}

#[test]
fn overlapping_file_rows_survive_compilation_with_only_changed_rows_repeated() {
    let row = "code".repeat(70);
    let first = format!("20: {row}\n21: {row}\n22: {row}\n");
    let second = format!("21: {row}\n22: {row}\n23: changed code\n");
    let mut history = Vec::new();
    for (start, end, numbered) in [(20, 22, first), (21, 23, second)] {
        history.extend(source_history_pair(
            FILE_READ_TOOL,
            serde_json::json!({"path":"src/main.rs","start_line":start,"end_line":end}),
            serde_json::json!({"status":"passed","output":{
                "path":"src/main.rs","sha256":"same-revision",
                "start_line":start,"end_line":end,"numbered_text":numbered
            }}),
        ));
    }
    let counter = |messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
    };
    let compiler = RoleSeparatedContextCompiler::new(counter);
    let mut request = focused_read_history_request();
    let goal = request.items.iter_mut().find(|item| item.class == ContextItemClass::ActiveGoal).unwrap();
    *goal = ContextItem::new("goal", ContextItemClass::ActiveGoal,
        "inspect overlapping source", vec!["evidence:retained".into()]);
    let baseline = compiler.compile_with_complete_tool_history(request.clone(), &history).unwrap();
    let reused = compile_with_visible_tool_reuse(&compiler, request, &history, None, true).unwrap();
    assert!(reused.exact_input_tokens < baseline.exact_input_tokens);
    reused.clone().reduce_output_budget(reused.reserved_output_tokens).unwrap();
    let model_prompt = serde_json::to_string(&reused.messages).unwrap();
    assert!(model_prompt.contains("exact lines 21-22 already visible"));
    assert!(model_prompt.contains("23: changed code"));
}

#[test]
fn numbered_read_history_shows_one_code_view_and_retains_raw_evidence() {
    let raw = "first\n界\nlast";
    let observation = ActionObservation {
        action_id: local_ai_core::ActionId::new(),
        status: ActionStatus::Passed,
        summary: "filesystem tool completed".into(),
        output: serde_json::json!({"path":"value.py","bytes":raw.len(),"sha256":Sha256Digest::hash(raw.as_bytes()),
            "text":raw,"numbered_text":"1: first\n2: 界\n3: last\n","start_line":1,"end_line":3,"total_lines":3}),
        evidence_sha256: Some(Sha256Digest::hash(b"full raw observation")),
    };
    let original = observation.clone();
    let projected = model_history_observation(FILE_READ_TOOL, &observation);
    assert!(projected.output.get("text").is_none());
    assert_eq!(
        projected.output["numbered_text"],
        observation.output["numbered_text"]
    );
    assert_eq!(projected.output["total_lines"], 3);
    assert_eq!(projected.evidence_sha256, observation.evidence_sha256);
    assert_eq!(observation, original);

    let history = source_history_pair(
        FILE_READ_TOOL,
        serde_json::json!({"path":"value.py"}),
        serde_json::json!({"status":projected.status,"output":projected.output}),
    );
    let counter = |messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
    };
    let compiled = RoleSeparatedContextCompiler::new(counter)
        .compile_with_recent_tool_history(focused_read_history_request(), &history)
        .unwrap();
    let mut facts = crate::cumulative_context_facts::PlatformFileFacts::default();
    crate::cumulative_context_facts::record_delivered_context(&mut facts, &compiled, 2);
    let delivered = &facts.files["value.py"];
    assert_eq!(
        delivered.delivered_sha256,
        Some(Sha256Digest::hash(raw.as_bytes()))
    );
    assert_eq!(delivered.delivered_ranges, vec![(1, 3)]);
    assert!(delivered.delivered_full_file);

    let mut large = observation;
    large.output["text"] = serde_json::json!("raw ".repeat(10000));
    large.output["numbered_text"] = serde_json::json!("100: 界\\\"code\n".repeat(5000));
    let bounded = model_history_observation(FILE_READ_TOOL, &large);
    assert!(bounded.output.get("text").is_none());
    assert!(bounded.output.get("numbered_text").is_none());
    assert_eq!(bounded.output["preview_is_numbered"], true);
    assert_eq!(bounded.output["preview_is_incomplete"], true);
    let history = source_history_pair(
        FILE_READ_TOOL,
        serde_json::json!({"path":"value.py"}),
        serde_json::json!({"status":bounded.status,"output":bounded.output}),
    );
    let compiled = RoleSeparatedContextCompiler::new(counter)
        .compile_with_recent_tool_history(focused_read_history_request(), &history)
        .unwrap();
    let mut omitted = crate::cumulative_context_facts::PlatformFileFacts::default();
    crate::cumulative_context_facts::record_delivered_context(&mut omitted, &compiled, 3);
    assert!(
        omitted.files.is_empty(),
        "incomplete previews cannot claim full-file delivery"
    );
    assert!(
        serde_json::to_string(&bounded.output["preview_text"])
            .unwrap()
            .len()
            <= MAX_FILE_READ_HISTORY_PREVIEW_JSON_BYTES
    );
    assert!(
        bounded.output["history_instruction"]
            .as_str()
            .unwrap()
            .contains("start_line/end_line")
    );
    assert!(
        !bounded.output["history_instruction"]
            .as_str()
            .unwrap()
            .contains("not a line range")
    );
}
use local_ai_memory::{DeliveryProfileBinding, ModelDeliveryProfile};

fn source_history_pair(name: &str, arguments: Value, output: Value) -> [ModelMessage; 2] {
    let call_id = MessageId::new();
    [
        ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(String::new())],
            reasoning_content: None,
            tool_calls: vec![ToolCallProposal {
                call_id,
                name: name.into(),
                arguments,
            }],
        },
        ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id,
                result: output,
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        },
    ]
}

fn focused_read_history_request() -> RoleSeparatedContextPackRequest {
    let items = [
        (
            "boundary",
            ContextItemClass::ControllerBoundary,
            "source-bound owner authority".into(),
        ),
        ("time", ContextItemClass::TrustedTime, "2026-10-07".into()),
        (
            "goal",
            ContextItemClass::ActiveGoal,
            "task-envelope ".repeat(1400),
        ),
        (
            "step",
            ContextItemClass::ActiveStepInput,
            "inspect and repair the task".into(),
        ),
        (
            "continuation",
            ContextItemClass::Continuation,
            "continue the current task".into(),
        ),
    ]
    .into_iter()
    .map(|(id, class, text)| ContextItem::new(id, class, text, vec!["evidence:retained".into()]))
    .collect();
    RoleSeparatedContextPackRequest {
        turn_kind: ContextTurnKind::BackgroundContinuation,
        delivery_profile: DeliveryProfileBinding {
            profile: ModelDeliveryProfile::FocusedExecution,
            revision: 1,
            head_sha256: Sha256Digest::hash(b"profile"),
        },
        context_window_tokens: 65_536,
        reserved_output_tokens: 20_480,
        items,
    }
}

#[test]
fn oversized_read_history_preserves_recent_search_and_explicit_partial_coverage() {
    let body = format!("// source header\n{}", "x".repeat(1_464_650));
    let full_read = ActionObservation {
        action_id: local_ai_core::ActionId::new(),
        status: ActionStatus::Passed,
        summary: "filesystem tool completed".into(),
        output: serde_json::json!({
            "path":"src/large.rs", "bytes":body.len(),
            "sha256":Sha256Digest::hash(body.as_bytes()), "text":body,
        }),
        evidence_sha256: Some(Sha256Digest::hash(b"complete durable read")),
    };
    let unchanged = full_read.clone();
    let projected = model_history_observation(FILE_READ_TOOL, &full_read);
    let mut history = Vec::new();
    history.extend(source_history_pair(
        "project.search",
        serde_json::json!({"query":"fn target_function"}),
        serde_json::json!({"status":"passed", "output":{
            "results":[{"path":"src/large.rs", "start_line":22432,
                "end_line":22511, "reason":"structural function target_function"}],
            "other_source_metadata":"m".repeat(4000),
        }}),
    ));
    history.extend(source_history_pair(
        FILE_READ_TOOL,
        serde_json::json!({"path":"src/large.rs"}),
        serde_json::to_value(&projected).unwrap(),
    ));
    let request = focused_read_history_request();
    let counter = |messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
    };
    let compiled = RoleSeparatedContextCompiler::new(counter)
        .compile_with_recent_tool_history(request.clone(), &history)
        .unwrap();
    let packing = compiled.recent_tool_history_packing.as_ref().unwrap();
    assert_eq!(
        packing.packed_exchange_count, 2,
        "a large read must not erase the earlier correct locator"
    );
    assert_eq!(compiled.messages[2..], history);
    assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
    assert_eq!(
        compiled,
        RoleSeparatedContextCompiler::new(counter)
            .compile_with_recent_tool_history(request, &history)
            .unwrap()
    );
    assert_eq!(
        full_read, unchanged,
        "the durable action and complete file stay unchanged"
    );
    assert_eq!(projected.evidence_sha256, full_read.evidence_sha256);
    assert_eq!(projected.output["path"], full_read.output["path"]);
    assert_eq!(projected.output["bytes"], full_read.output["bytes"]);
    assert_eq!(projected.output["sha256"], full_read.output["sha256"]);
    assert_eq!(
        projected.output["full_result_evidence_sha256"],
        serde_json::json!(full_read.evidence_sha256)
    );
    assert_eq!(projected.output["preview_is_incomplete"], true);
    assert!(
        projected.output.get("text").is_none(),
        "a partial preview cannot claim a full delivered file"
    );
    assert!(projected.output["preview_text"].as_str().unwrap().len() <= 8192);
    assert!(serde_json::to_vec(&projected).unwrap().len() < 10_000);
}

#[test]
fn read_history_preview_preserves_unicode_and_never_changes_small_failed_or_unretained_reads() {
    let body = "界🦀".repeat(5000);
    let observation = ActionObservation {
        action_id: local_ai_core::ActionId::new(),
        status: ActionStatus::Passed,
        summary: "filesystem tool completed".into(),
        output: serde_json::json!({"path":"src/unicode.rs", "bytes":body.len(),
            "text":body, "sha256":Sha256Digest::hash(body.as_bytes())}),
        evidence_sha256: Some(Sha256Digest::hash(b"retained unicode read")),
    };
    let projected = model_history_observation(FILE_READ_TOOL, &observation);
    let preview = projected.output["preview_text"].as_str().unwrap();
    assert!(body.starts_with(preview));
    assert!(preview.len() <= 8192);
    assert_eq!(projected.output["preview_bytes"], preview.len());
    assert_eq!(projected.output["preview_ends_mid_line"], true);
    for (status, retained, text) in [
        (ActionStatus::Passed, true, "small file"),
        (ActionStatus::Failed, true, body.as_str()),
        (ActionStatus::Passed, false, body.as_str()),
    ] {
        let mut other = observation.clone();
        other.status = status;
        other.evidence_sha256 = retained.then(|| Sha256Digest::hash(b"retained"));
        other.output["text"] = serde_json::json!(text);
        assert_eq!(model_history_observation(FILE_READ_TOOL, &other), other);
    }
    assert_eq!(
        model_history_observation("process.run", &observation),
        observation
    );
    let mut escaped = observation.clone();
    escaped.output["text"] = serde_json::json!("\0\n\\\"\t".repeat(6000));
    let projected = model_history_observation(FILE_READ_TOOL, &escaped);
    assert!(
        serde_json::to_string(&projected.output["preview_text"])
            .unwrap()
            .len()
            <= MAX_FILE_READ_HISTORY_PREVIEW_JSON_BYTES
    );
}

#[test]
#[ignore = "requires the retained read/search evidence from the owner-stopped run"]
fn retained_oversized_read_keeps_earlier_search_in_model_history() {
    let config_path = std::env::var_os("LOCAL_AI_RETAINED_CONTEXT_HISTORY_CONFIG")
        .expect("retained read/search fixture config");
    let config: Value = serde_json::from_slice(&fs::read(config_path).unwrap()).unwrap();
    let evidence = EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
    let mut history = Vec::new();
    for exchange in config["exchanges"].as_array().unwrap() {
        let response_sha256 = serde_json::from_value(exchange["response_sha256"].clone()).unwrap();
        let observation_sha256 =
            serde_json::from_value(exchange["observation_sha256"].clone()).unwrap();
        let response = read_retained_model_response(&evidence, response_sha256).unwrap();
        let mut assistant = response.message;
        assistant.reasoning_content = None;
        let [call] = assistant.tool_calls.as_slice() else {
            panic!("one retained call per exchange");
        };
        let observation: ActionObservation =
            read_evidence_json(&evidence, observation_sha256).unwrap();
        let projected = model_history_observation(&call.name, &observation);
        let tool = ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: call.call_id,
                result: serde_json::to_value(&projected).unwrap(),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        };
        if call.name == FILE_READ_TOOL {
            assert!(observation.output["text"].as_str().unwrap().len() > 1_000_000);
            assert_eq!(projected.output["preview_is_incomplete"], true);
            assert!(projected.output.get("text").is_none());
            assert_eq!(projected.evidence_sha256, observation.evidence_sha256);
        }
        history.extend([assistant, tool]);
    }
    let counter = |messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
    };
    let compiled = RoleSeparatedContextCompiler::new(counter)
        .compile_with_recent_tool_history(focused_read_history_request(), &history)
        .unwrap();
    assert_eq!(
        compiled
            .recent_tool_history_packing
            .unwrap()
            .packed_exchange_count,
        2
    );
    assert_eq!(compiled.messages[2..], history);
    assert!(
        serde_json::to_string(&compiled.messages)
            .unwrap()
            .contains("22432")
    );
    assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
}

#[test]
#[ignore = "requires the audited interrupted-writer evidence and private memory snapshot"]
fn retained_interrupted_writer_history_survives_next_turn_and_reopen() {
    let config_path = std::env::var_os("LOCAL_AI_RETAINED_WRITER_HISTORY_CONFIG")
        .expect("audited retained-history fixture config");
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(config_path).unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let memory_path = root.path().join("memory.db");
    fs::copy(config["memory_snapshot"].as_str().unwrap(), &memory_path).unwrap();
    local_ai_host::private_fs::restrict(&memory_path).unwrap();
    let evidence_path = config["evidence_path"].as_str().unwrap();
    let evidence = EvidenceStore::open(evidence_path).unwrap();
    let observed = config["observed_at_ms"].as_i64().unwrap();
    let memory = MemoryStore::open(&memory_path, observed).unwrap();
    let request: CumulativeBackgroundContextRequest =
        serde_json::from_value(config["request"].clone()).unwrap();
    let attempt_id = serde_json::from_value(config["action_attempt_id"].clone()).unwrap();
    let attempt = memory.action_attempt(attempt_id).unwrap();
    let response_sha256 = serde_json::from_value(config["response_sha256"].clone()).unwrap();

    // The public response deliberately omits transient argument bytes. Using
    // its metadata alone reproduces the original next-turn binding failure.
    let metadata: ModelResponse = read_evidence_json(&evidence, response_sha256).unwrap();
    assert!(metadata.incomplete_tool_calls[0].arguments.is_empty());
    assert!(matches!(
        recent_history_tool_call(&evidence, &metadata, &attempt),
        Err(CumulativePlatformError::InvalidBackgroundContext)
    ));
    let hydrated = read_retained_model_response(&evidence, response_sha256).unwrap();
    assert_eq!(hydrated.incomplete_tool_calls[0].arguments.len(), 6474);
    let (_, recovered, canonical_sha256) =
        recent_history_tool_call(&evidence, &hydrated, &attempt).unwrap();
    assert_eq!(canonical_sha256, attempt.arguments_sha256);
    assert_eq!(recovered.name, "file.write");
    assert_eq!(recovered.arguments["operation"], "new");
    let files = recovered.arguments["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0]["text"].as_str().unwrap().len(), 76);
    assert_eq!(files[1]["text"].as_str().unwrap().len(), 5880);
    assert!(files.iter().all(|file| file["complete"] == false));
    assert!(
        recovered
            .arguments
            .get("after_success_step_status")
            .is_none()
    );

    // Exercise the real context/history caller, not only the recovery helper.
    let first = resolve_recent_tool_history(&memory, &evidence, &request)
        .expect("bind the next turn to the settled recovered write");
    assert_eq!(
        first.len(),
        usize::try_from(config["expected_message_count"].as_u64().unwrap()).unwrap()
    );
    let assistant = &first[first.len() - 2];
    assert_eq!(assistant.role, ModelRole::Assistant);
    assert_eq!(assistant.tool_calls, vec![recovered]);
    assert!(assistant.reasoning_content.is_none());
    assert_eq!(first.last().unwrap().role, ModelRole::Tool);
    let [ContentPart::ToolResult { result, .. }] = first.last().unwrap().content.as_slice() else {
        panic!("native tool result must accompany the recovered call");
    };
    assert_eq!(result["output"]["workspace_mutated"], false);
    assert_eq!(result["output"]["open_writes"].as_array().unwrap().len(), 2);
    drop(memory);
    drop(evidence);
    let memory = MemoryStore::open(&memory_path, observed).unwrap();
    let evidence = EvidenceStore::open(evidence_path).unwrap();
    assert_eq!(
        resolve_recent_tool_history(&memory, &evidence, &request).unwrap(),
        first
    );

    let mut mismatched = request;
    mismatched
        .recent_tool_exchanges
        .push(CumulativeSettledToolExchangeRef {
            model_turn_id: ModelTurnId::new(),
            action_attempt_id: attempt_id,
        });
    assert!(matches!(
        resolve_recent_tool_history(&memory, &evidence, &mismatched),
        Err(CumulativePlatformError::InvalidBackgroundContext)
    ));
}

#[test]
#[ignore = "requires the audited successful writer recovery and private memory snapshot"]
fn retained_successful_writer_recovery_delivers_bounded_continuity() {
    let config_path = std::env::var_os("LOCAL_AI_SETTLED_WRITER_CONTINUITY_CONFIG")
        .expect("retained successful-writer fixture config");
    let config: Value = serde_json::from_slice(&fs::read(config_path).unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let memory_path = root.path().join("memory.db");
    fs::copy(config["memory_snapshot"].as_str().unwrap(), &memory_path).unwrap();
    let evidence_path = config["evidence_path"].as_str().unwrap();
    let observed = config["observed_at_ms"].as_i64().unwrap();
    let step: CumulativeAgentSessionStep =
        serde_json::from_value(config["recovered_step"].clone()).unwrap();
    let ordinary: CumulativeAgentSessionStep =
        serde_json::from_value(config["ordinary_step"].clone()).unwrap();
    let original_request: ModelRequest =
        serde_json::from_value(config["next_request"].clone()).unwrap();
    assert!(
        !serde_json::to_string(&original_request)
            .unwrap()
            .contains("output_limit_recovery")
    );

    let memory = MemoryStore::open(&memory_path, observed).unwrap();
    let evidence = EvidenceStore::open(evidence_path).unwrap();
    let recovery = settled_write_output_limit_recovery(&memory, &evidence, &step)
        .unwrap()
        .expect("successful prefix recovery must retain advisory continuity");
    assert_eq!(recovery["status"], "output_limit");
    assert_eq!(recovery["recovery_action_status"], "passed");
    assert_eq!(recovery["workspace_changed"], false);
    assert_eq!(
        recovery["continuity"]["response_evidence_sha256"],
        config["response_sha256"]
    );
    assert_eq!(
        recovery["continuity"]["reasoning_evidence_sha256"],
        config["reasoning_sha256"]
    );
    assert_eq!(recovery["continuity"]["output_tokens"], 20480);
    let tail = recovery["continuity"]["reasoning_tail"].as_str().unwrap();
    assert!(tail.len() <= MAX_OUTPUT_LIMIT_CONTINUITY_TAIL_BYTES);
    assert!(tail.contains("Let me write the files."));
    assert!(
        recovery["instruction"]
            .as_str()
            .unwrap()
            .contains("does not finalize files")
    );
    assert!(
        settled_write_output_limit_recovery(&memory, &evidence, &ordinary)
            .unwrap()
            .is_none()
    );

    let mut request = focused_read_history_request();
    let continuation = request
        .items
        .iter_mut()
        .find(|item| item.class == ContextItemClass::Continuation)
        .unwrap();
    let mut source_ids = continuation.source_ids.clone();
    source_ids.push(format!("evidence:{}", config["response_sha256"]));
    *continuation = ContextItem::new(
        "output_limit_recovery",
        ContextItemClass::Continuation,
        serde_json::to_string(&recovery).unwrap(),
        source_ids,
    );
    let history = &original_request.messages[2..];
    let counter = |messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
    };
    let compiled = RoleSeparatedContextCompiler::new(counter)
        .compile_with_recent_tool_history(request, history)
        .unwrap();
    let delivered = serde_json::to_string(&compiled.messages).unwrap();
    assert!(delivered.contains("output_limit_recovery"));
    assert!(delivered.contains("reasoning_tail"));
    assert!(delivered.contains("open_writes"));
    assert_eq!(compiled.messages[2..], *history);
    assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);

    drop(memory);
    let reopened = MemoryStore::open(&memory_path, observed).unwrap();
    assert_eq!(
        settled_write_output_limit_recovery(&reopened, &evidence, &step).unwrap(),
        Some(recovery)
    );
    let mut mismatched = step;
    let CumulativeAgentSessionStep::ToolSettled { call_id, .. } = &mut mismatched else {
        panic!("fixture is a settled write");
    };
    *call_id = MessageId::new();
    assert!(settled_write_output_limit_recovery(&reopened, &evidence, &mismatched).is_err());
}

#[test]
fn function_read_history_preserves_each_numbered_body_and_location_metadata() {
    let observation=ActionObservation {action_id:ActionId::new(),status:ActionStatus::Passed,summary:"selected functions".into(),evidence_sha256:Some(Sha256Digest::hash(b"exact source")),output:serde_json::json!({"mode":"function","path":"a.py","text":"","functions":[{"path":"a.py","text":"def login():\n    return 1\n","numbered_text":"1: def login():\n2:     return 1\n","start_line":1,"end_line":2,"qualified_name":"login","sha256":Sha256Digest::hash(b"file")}],"matches":[],"missing_functions":[]})};
    let projected=model_history_observation(FILE_READ_TOOL,&observation);assert!(projected.output["functions"][0].get("text").is_none());assert_eq!(projected.output["functions"][0]["numbered_text"],"1: def login():\n2:     return 1\n");assert_eq!(projected.output["functions"][0]["qualified_name"],"login");
}
