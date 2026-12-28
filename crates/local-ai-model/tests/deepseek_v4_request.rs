use local_ai_core::{
    ContentPart, MessageId, ModelMessage, ModelOutputConstraint, ModelRequest, ModelRole,
    ReasoningEffort, SamplingParameters, SessionId, ToolCallConstraint, ToolCallProposal,
    ToolDefinition,
};
use local_ai_model::deepseek_v4::ParseLimits;
use local_ai_model::{
    DeepSeekRequestError, DeepSeekV4RenderConfig, parse_deepseek_v4_response,
    render_deepseek_v4_request,
};

fn message(role: ModelRole, text: &str) -> ModelMessage {
    ModelMessage {
        role,
        content: vec![ContentPart::Text(text.to_owned())],
        reasoning_content: None,
        tool_calls: Vec::new(),
    }
}

fn request(messages: Vec<ModelMessage>, tools: Vec<ToolDefinition>) -> ModelRequest {
    ModelRequest {
        request_id: MessageId::new(),
        session_id: SessionId::new(),
        messages,
        tools,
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

fn tool(name: &str) -> ToolDefinition {
    ToolDefinition {
        name: name.to_owned(),
        description: "Read a file".to_owned(),
        input_schema: serde_json::json!({
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": false
        }),
    }
}

#[test]
fn typed_multiturn_tool_history_renders_native_dsml() {
    let call_id = MessageId::new();
    let mut assistant = message(ModelRole::Assistant, "");
    assistant.reasoning_content = Some("I should inspect the file.".to_owned());
    assistant.tool_calls.push(ToolCallProposal {
        call_id,
        name: "file_read".to_owned(),
        arguments: serde_json::json!({"path": "src/lib.rs"}),
    });
    let result = ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id,
            result: serde_json::json!({"text": "pub fn run() {}"}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    };
    let rendered = render_deepseek_v4_request(
        &request(
            vec![
                message(ModelRole::System, "You are a coding agent."),
                message(ModelRole::User, "Inspect the file."),
                assistant,
                result,
            ],
            vec![tool("file_read")],
        ),
        DeepSeekV4RenderConfig::default(),
    )
    .expect("valid request");
    assert!(rendered.prompt.starts_with("<｜begin▁of▁sentence｜>"));
    assert!(
        rendered
            .prompt
            .contains("<｜DSML｜invoke name=\"file_read\">")
    );
    assert!(
        rendered
            .prompt
            .contains("<tool_result>{\"text\":\"pub fn run() {}\"}</tool_result>")
    );
    assert!(rendered.prompt.ends_with("<｜Assistant｜><think>"));
    assert_eq!(rendered.declared_tools, ["file_read"]);
}

#[test]
fn exact_current_turn_constraint_narrows_generation_but_keeps_base_history_valid() {
    let historical_call_id = MessageId::new();
    let mut historical = message(ModelRole::Assistant, "");
    historical.tool_calls.push(ToolCallProposal {
        call_id: historical_call_id,
        name: "file_read".to_owned(),
        arguments: serde_json::json!({"path": "src/old.rs"}),
    });
    let historical_result = ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id: historical_call_id,
            result: serde_json::json!({"status": "passed"}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    };
    let mut constrained = request(
        vec![
            message(ModelRole::User, "Continue the exact step."),
            historical,
            historical_result,
        ],
        vec![tool("file_read"), tool("file_write")],
    );
    constrained.tool_call_constraint = Some(ToolCallConstraint {
        name: "file_read".to_owned(),
        arguments: serde_json::json!({"path": "src/new.rs"}),
    });

    let rendered = render_deepseek_v4_request(&constrained, DeepSeekV4RenderConfig::default())
        .expect("base-valid history and exact current constraint render");

    assert_eq!(rendered.declared_tools, ["file_read"]);
    assert!(
        rendered.prompt.contains("\"const\": \"src/new.rs\""),
        "{}",
        rendered.prompt
    );
    assert!(rendered.prompt.contains("src/old.rs"));
    assert!(!rendered.prompt.contains("file_write"));
}

#[test]
fn evicted_historical_tool_replays_without_generation_authority() {
    let call_id = MessageId::new();
    let mut historical = message(ModelRole::Assistant, "");
    historical.tool_calls.push(ToolCallProposal {
        call_id,
        name: "file_read".to_owned(),
        arguments: serde_json::json!({"path": "src/old.rs"}),
    });
    let result = ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id,
            result: serde_json::json!({"status": "passed"}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    };
    let mut continued = request(
        vec![
            message(ModelRole::User, "Inspect then continue."),
            historical,
            result,
        ],
        vec![tool("file_write")],
    );
    continued.historical_tool_names = vec!["file_read".to_owned()];

    let rendered = render_deepseek_v4_request(&continued, DeepSeekV4RenderConfig::default())
        .expect("history-only name renders");

    assert_eq!(rendered.declared_tools, ["file_write"]);
    assert!(
        rendered
            .prompt
            .contains("<｜DSML｜invoke name=\"file_read\">")
    );
    let stale_completion = "done</think>\n\n<｜DSML｜tool_calls>\n<｜DSML｜invoke name=\"file_read\">\n<｜DSML｜parameter name=\"path\" string=\"true\">src/new.rs</｜DSML｜parameter>\n</｜DSML｜invoke>\n</｜DSML｜tool_calls><｜end▁of▁sentence｜>";
    assert!(matches!(
        parse_deepseek_v4_response(&rendered, stale_completion, ParseLimits::default()),
        Err(DeepSeekRequestError::Codec(_) | DeepSeekRequestError::UndeclaredTool(_))
    ));
}

#[test]
fn historical_name_must_be_explicit_and_bounded() {
    let call_id = MessageId::new();
    let mut historical = message(ModelRole::Assistant, "");
    historical.tool_calls.push(ToolCallProposal {
        call_id,
        name: "file_read".to_owned(),
        arguments: serde_json::json!({"path": "src/lib.rs"}),
    });
    let result = ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id,
            result: serde_json::json!({"status": "passed"}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    };
    let missing = request(vec![historical, result], vec![tool("file_write")]);
    assert!(matches!(
        render_deepseek_v4_request(&missing, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::UndeclaredTool(ref name)) if name == "file_read"
    ));

    let mut invalid = request(vec![message(ModelRole::User, "continue")], vec![]);
    invalid.historical_tool_names = vec!["bad.name".to_owned()];
    assert!(matches!(
        render_deepseek_v4_request(&invalid, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::InvalidHistoricalToolName(_))
    ));

    let mut duplicate = request(vec![message(ModelRole::User, "continue")], vec![]);
    duplicate.historical_tool_names = vec!["old_tool".to_owned(), "old_tool".to_owned()];
    assert!(matches!(
        render_deepseek_v4_request(&duplicate, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::DuplicateHistoricalToolName(_))
    ));

    let mut oversized = request(vec![message(ModelRole::User, "continue")], vec![]);
    oversized.historical_tool_names = (0..129).map(|index| format!("old_{index}")).collect();
    assert!(matches!(
        render_deepseek_v4_request(&oversized, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::TooManyHistoricalToolNames)
    ));

    let mut absent = request(vec![message(ModelRole::User, "continue")], vec![]);
    absent.historical_tool_names = vec!["old_tool".to_owned()];
    assert!(matches!(
        render_deepseek_v4_request(&absent, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::HistoricalToolNameAbsent(_))
    ));
}

#[test]
fn undeclared_exact_constraint_is_rejected() {
    let mut constrained = request(
        vec![message(ModelRole::User, "Continue the exact step.")],
        vec![tool("file_read")],
    );
    constrained.tool_call_constraint = Some(ToolCallConstraint {
        name: "invented.tool".to_owned(),
        arguments: serde_json::json!({}),
    });

    assert_eq!(
        render_deepseek_v4_request(&constrained, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::InvalidToolCallConstraint(
            "invented.tool".to_owned()
        ))
    );
}

#[test]
fn native_adapter_rejects_unqualified_structured_output() {
    let mut constrained = request(
        vec![message(ModelRole::User, "Return structured output.")],
        Vec::new(),
    );
    constrained.output_constraint = Some(ModelOutputConstraint {
        json_schema: serde_json::json!({
            "type": "object",
            "properties": {"status": {"type": "string"}},
            "required": ["status"],
            "additionalProperties": false
        }),
    });

    assert_eq!(
        render_deepseek_v4_request(&constrained, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::StructuredOutputUnsupported)
    );
}

#[test]
fn native_adapter_rejects_unqualified_reasoning_budget() {
    let mut bounded = request(
        vec![message(ModelRole::User, "Bound the reasoning phase.")],
        Vec::new(),
    );
    bounded.max_reasoning_tokens = Some(64);

    assert_eq!(
        render_deepseek_v4_request(&bounded, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::ReasoningBudgetUnsupported)
    );
}

#[test]
fn reasoning_effort_is_selected_by_each_request() {
    let mut max_request = request(
        vec![message(ModelRole::User, "Solve the difficult problem.")],
        Vec::new(),
    );
    max_request.reasoning_effort = ReasoningEffort::Max;
    let max_prompt = render_deepseek_v4_request(&max_request, DeepSeekV4RenderConfig::default())
        .expect("max-effort request renders")
        .prompt;
    assert!(
        max_prompt.starts_with(
            "<｜begin▁of▁sentence｜>Reasoning Effort: Beyond maximum — exhaustive, relentless, and uncompromising."
        )
    );

    max_request.reasoning_effort = ReasoningEffort::Low;
    let low_prompt = render_deepseek_v4_request(&max_request, DeepSeekV4RenderConfig::default())
        .expect("low-effort request renders")
        .prompt;
    assert!(!low_prompt.contains("Reasoning Effort:"));
}

#[test]
fn invalid_history_and_media_fail_before_inference() {
    let no_cue = request(vec![message(ModelRole::System, "system")], Vec::new());
    assert_eq!(
        render_deepseek_v4_request(&no_cue, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::MissingGenerationCue)
    );

    let mut image = message(ModelRole::User, "look");
    image.content.push(ContentPart::Image {
        evidence_sha256: local_ai_core::Sha256Digest::hash(b"image"),
        media_type: "image/png".to_owned(),
    });
    assert_eq!(
        render_deepseek_v4_request(
            &request(vec![image], Vec::new()),
            DeepSeekV4RenderConfig::default()
        ),
        Err(DeepSeekRequestError::MultimodalUnsupported)
    );
}

#[test]
fn unknown_and_duplicate_tool_linkage_fails_closed() {
    let call_id = MessageId::new();
    let result = ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id,
            result: serde_json::json!({"ok": true}),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    };
    assert_eq!(
        render_deepseek_v4_request(
            &request(vec![result], Vec::new()),
            DeepSeekV4RenderConfig::default()
        ),
        Err(DeepSeekRequestError::UnknownToolResult(call_id))
    );

    let duplicate = request(
        vec![message(ModelRole::User, "use a tool")],
        vec![tool("file_read"), tool("file_read")],
    );
    assert_eq!(
        render_deepseek_v4_request(&duplicate, DeepSeekV4RenderConfig::default()),
        Err(DeepSeekRequestError::DuplicateTool("file_read".to_owned()))
    );
}

#[test]
fn strict_completion_becomes_replayable_assistant_history() {
    let rendered = render_deepseek_v4_request(
        &request(
            vec![message(ModelRole::User, "Inspect the file")],
            vec![tool("file_read")],
        ),
        DeepSeekV4RenderConfig::default(),
    )
    .expect("request renders");
    let parsed = parse_deepseek_v4_response(
        &rendered,
        "I need the file.</think>\n\n<｜DSML｜tool_calls>\n<｜DSML｜invoke name=\"file_read\">\n<｜DSML｜parameter name=\"path\" string=\"true\">src/lib.rs</｜DSML｜parameter>\n</｜DSML｜invoke>\n</｜DSML｜tool_calls><｜end▁of▁sentence｜>",
        ParseLimits::default(),
    )
    .expect("strict completion parses");
    assert_eq!(parsed.message.role, ModelRole::Assistant);
    assert_eq!(
        parsed.message.reasoning_content.as_deref(),
        Some("I need the file.")
    );
    assert_eq!(parsed.message.tool_calls.len(), 1);
    assert_eq!(parsed.message.tool_calls[0].name, "file_read");
    assert_eq!(
        parsed.message.tool_calls[0].arguments,
        serde_json::json!({"path": "src/lib.rs"})
    );
}

#[test]
fn generated_arguments_are_checked_while_rejected_historical_arguments_can_replay() {
    let rendered = render_deepseek_v4_request(
        &request(
            vec![message(ModelRole::User, "Inspect the file")],
            vec![tool("file_read")],
        ),
        DeepSeekV4RenderConfig::default(),
    )
    .expect("request renders");
    let invalid_completion = "I need the file.</think>\n\n<｜DSML｜tool_calls>\n<｜DSML｜invoke name=\"file_read\">\n<｜DSML｜parameter name=\"unexpected\" string=\"true\">src/lib.rs</｜DSML｜parameter>\n</｜DSML｜invoke>\n</｜DSML｜tool_calls><｜end▁of▁sentence｜>";
    assert!(matches!(
        parse_deepseek_v4_response(&rendered, invalid_completion, ParseLimits::default()),
        Err(DeepSeekRequestError::InvalidToolArguments { .. })
    ));

    let mut historical = message(ModelRole::Assistant, "");
    let historical_call_id = MessageId::new();
    historical.tool_calls.push(ToolCallProposal {
        call_id: historical_call_id,
        name: "file_read".to_owned(),
        arguments: serde_json::json!({"unexpected": "src/lib.rs"}),
    });
    let failed_result = ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id: historical_call_id,
            result: serde_json::json!({
                "status": "failed",
                "error_code": "invalid_tool_arguments",
                "recoverable": true
            }),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    };
    render_deepseek_v4_request(
        &request(
            vec![
                historical,
                failed_result,
                message(ModelRole::User, "continue"),
            ],
            vec![tool("file_read")],
        ),
        DeepSeekV4RenderConfig::default(),
    )
    .expect("controller-rejected historical arguments remain replayable");
}

#[test]
fn invalid_or_external_tool_schemas_fail_before_inference() {
    let external = ToolDefinition {
        name: "external".to_owned(),
        description: "must stay offline".to_owned(),
        input_schema: serde_json::json!({
            "type": "object",
            "properties": {"value": {"$ref": "https://example.com/schema.json"}}
        }),
    };
    assert!(matches!(
        render_deepseek_v4_request(
            &request(vec![message(ModelRole::User, "run")], vec![external]),
            DeepSeekV4RenderConfig::default()
        ),
        Err(DeepSeekRequestError::InvalidToolSchema { .. })
    ));
}
