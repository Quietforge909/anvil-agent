use crate::deepseek_v4::{
    CodecError, OrderedMap, OrderedValue, ParseLimits, RenderOptions, ThinkingMode,
    encode_messages, parse_completion,
};
use crate::{ToolSchemaError, ToolSchemaLimits, ToolSchemaValidator};
use local_ai_core::{
    ContentPart, MessageId, ModelMessage, ModelRequest, ModelRole, ToolCallConstraint,
    ToolCallProposal, ToolDefinition,
};
use serde_json::Value;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeepSeekV4RenderConfig {
    pub thinking_mode: ThinkingMode,
    pub drop_thinking: bool,
    pub max_prompt_bytes: usize,
    pub tool_schema_limits: ToolSchemaLimits,
}

impl Default for DeepSeekV4RenderConfig {
    fn default() -> Self {
        Self {
            thinking_mode: ThinkingMode::Thinking,
            drop_thinking: true,
            max_prompt_bytes: 16 * 1024 * 1024,
            tool_schema_limits: ToolSchemaLimits::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RenderedDeepSeekV4Request {
    pub prompt: String,
    pub declared_tools: Vec<String>,
    pub thinking_mode: ThinkingMode,
    prepared_tools: Vec<PreparedTool>,
}

impl PartialEq for RenderedDeepSeekV4Request {
    fn eq(&self, other: &Self) -> bool {
        self.prompt == other.prompt
            && self.declared_tools == other.declared_tools
            && self.thinking_mode == other.thinking_mode
    }
}

impl Eq for RenderedDeepSeekV4Request {}

#[derive(Clone, Debug)]
struct PreparedTool {
    name: String,
    validator: ToolSchemaValidator,
}

struct RenderedTools {
    schemas: Vec<OrderedValue>,
    names: Vec<String>,
    prepared: Vec<PreparedTool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedDeepSeekV4Response {
    pub message: ModelMessage,
}

#[derive(Debug, Error, PartialEq)]
pub enum DeepSeekRequestError {
    #[error("model request must contain at least one message")]
    EmptyMessages,
    #[error("DeepSeek V4 request must end in a user or tool turn")]
    MissingGenerationCue,
    #[error("message {index} contains content unsupported for role {role:?}")]
    UnsupportedContent { index: usize, role: ModelRole },
    #[error("DeepSeek V4 Flash text adapter does not accept image or video content")]
    MultimodalUnsupported,
    #[error("tool count exceeds the DeepSeek V4 limit of 128")]
    TooManyTools,
    #[error("historical tool-name count exceeds the DeepSeek V4 limit of 128")]
    TooManyHistoricalToolNames,
    #[error("historical tool name {0:?} is invalid")]
    InvalidHistoricalToolName(String),
    #[error("historical tool name {0:?} is duplicated")]
    DuplicateHistoricalToolName(String),
    #[error("historical tool name {0:?} does not occur in retained assistant history")]
    HistoricalToolNameAbsent(String),
    #[error("tool definition {0:?} is duplicated")]
    DuplicateTool(String),
    #[error("exact tool-call constraint references undeclared tool {0:?}")]
    InvalidToolCallConstraint(String),
    #[error("structured text output is not qualified by the native DeepSeek V4 adapter")]
    StructuredOutputUnsupported,
    #[error("reasoning token budgets are not qualified by the native DeepSeek V4 adapter")]
    ReasoningBudgetUnsupported,
    #[error("tool definition {tool:?} has an invalid executable schema: {source}")]
    InvalidToolSchema {
        tool: String,
        source: ToolSchemaError,
    },
    #[error("assistant tool-call ID is duplicated: {0}")]
    DuplicateToolCall(MessageId),
    #[error("assistant proposed undeclared tool {0:?}")]
    UndeclaredTool(String),
    #[error("tool result references an unknown or already-consumed call: {0}")]
    UnknownToolResult(MessageId),
    #[error("tool {tool:?} arguments are not executable: {source}")]
    InvalidToolArguments {
        tool: String,
        source: ToolSchemaError,
    },
    #[error("prompt exceeds configured limit of {limit} bytes")]
    PromptTooLarge { limit: usize },
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error("JSON serialization failed: {0}")]
    Json(String),
}

/// Convert the provider-neutral request into a checked native V4 prompt.
///
/// # Errors
///
/// Returns [`DeepSeekRequestError`] when conversation history is structurally
/// incomplete, uses unsupported media, references invalid tools, contains
/// reserved native markers, or exceeds the configured prompt byte limit.
pub fn render_deepseek_v4_request(
    request: &ModelRequest,
    config: DeepSeekV4RenderConfig,
) -> Result<RenderedDeepSeekV4Request, DeepSeekRequestError> {
    if request.messages.is_empty() {
        return Err(DeepSeekRequestError::EmptyMessages);
    }
    if request.output_constraint.is_some() {
        return Err(DeepSeekRequestError::StructuredOutputUnsupported);
    }
    if request.max_reasoning_tokens.is_some() {
        return Err(DeepSeekRequestError::ReasoningBudgetUnsupported);
    }
    if !matches!(
        request.messages.last().map(|message| message.role),
        Some(ModelRole::User | ModelRole::Tool)
    ) {
        return Err(DeepSeekRequestError::MissingGenerationCue);
    }
    let RenderedTools {
        schemas: base_tools,
        names: base_names,
        prepared: base_prepared_tools,
    } = render_tools(&request.tools, config.tool_schema_limits)?;
    let mut messages = render_history(request, &base_prepared_tools, !base_tools.is_empty())?;
    let (tools, declared_tools, prepared_tools) =
        if let Some(constraint) = &request.tool_call_constraint {
            let definition = request
                .tools
                .iter()
                .find(|definition| definition.name == constraint.name)
                .ok_or_else(|| {
                    DeepSeekRequestError::InvalidToolCallConstraint(constraint.name.clone())
                })?;
            let prepared = base_prepared_tools
                .iter()
                .find(|prepared| prepared.name == constraint.name)
                .ok_or_else(|| {
                    DeepSeekRequestError::InvalidToolCallConstraint(constraint.name.clone())
                })?;
            prepared
                .validator
                .validate(&constraint.arguments)
                .map_err(|source| DeepSeekRequestError::InvalidToolArguments {
                    tool: constraint.name.clone(),
                    source,
                })?;
            (
                vec![render_exact_tool(definition, constraint)],
                vec![constraint.name.clone()],
                vec![prepared.clone()],
            )
        } else {
            (base_tools, base_names, base_prepared_tools)
        };
    if !tools.is_empty() {
        if let Some(system) = messages
            .iter_mut()
            .find(|message| message.get("role").and_then(OrderedValue::as_str) == Some("system"))
        {
            system
                .as_object_mut()
                .ok_or(CodecError::InvalidMessage { index: 0 })?
                .insert("tools".to_owned(), OrderedValue::Array(tools));
        } else {
            messages.insert(
                0,
                object([
                    ("role", OrderedValue::String("system".to_owned())),
                    ("content", OrderedValue::String(String::new())),
                    ("tools", OrderedValue::Array(tools)),
                ]),
            );
        }
    }

    let prompt = encode_messages(
        &messages,
        RenderOptions {
            thinking_mode: config.thinking_mode,
            drop_thinking: config.drop_thinking,
            add_bos: true,
            reasoning_effort: request.reasoning_effort,
        },
    )?;
    if prompt.len() > config.max_prompt_bytes {
        return Err(DeepSeekRequestError::PromptTooLarge {
            limit: config.max_prompt_bytes,
        });
    }
    Ok(RenderedDeepSeekV4Request {
        prompt,
        declared_tools,
        thinking_mode: config.thinking_mode,
        prepared_tools,
    })
}

fn render_history(
    request: &ModelRequest,
    current_tools: &[PreparedTool],
    reserve_tool_injection: bool,
) -> Result<Vec<OrderedValue>, DeepSeekRequestError> {
    let mut replayable_names = current_tools
        .iter()
        .map(|tool| tool.name.as_str())
        .collect::<HashSet<_>>();
    replayable_names.extend(validate_historical_tool_names(
        &request.historical_tool_names,
        &request.messages,
    )?);
    let mut outstanding_calls = HashSet::new();
    let mut messages =
        Vec::with_capacity(request.messages.len() + usize::from(reserve_tool_injection));
    for (index, message) in request.messages.iter().enumerate() {
        messages.push(render_message(
            message,
            index,
            &replayable_names,
            &mut outstanding_calls,
        )?);
    }
    Ok(messages)
}

fn render_exact_tool(definition: &ToolDefinition, constraint: &ToolCallConstraint) -> OrderedValue {
    let description = format!(
        "{}\nController-evidenced exact next call; the const schema is the only admitted argument object for this generation.",
        definition.description
    );
    let parameters = ordered_from_json(&constraint.exact_input_schema());
    object([
        ("type", OrderedValue::String("function".to_owned())),
        (
            "function",
            object([
                ("name", OrderedValue::String(definition.name.clone())),
                ("description", OrderedValue::String(description)),
                ("parameters", parameters),
            ]),
        ),
    ])
}

/// Parse one complete native continuation into provider-neutral history.
///
/// # Errors
///
/// Returns [`DeepSeekRequestError`] when the completion violates the strict V4
/// codec, proposes an undeclared tool, violates its JSON Schema, or exceeds
/// configured parser limits.
pub fn parse_deepseek_v4_response(
    request: &RenderedDeepSeekV4Request,
    completion: &str,
    limits: ParseLimits,
) -> Result<ParsedDeepSeekV4Response, DeepSeekRequestError> {
    let declared = request
        .declared_tools
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let parsed = parse_completion(completion, request.thinking_mode, &declared, limits)?;
    let mut tool_calls = Vec::with_capacity(parsed.tool_calls.len());
    for call in parsed.tool_calls {
        let arguments = call.arguments.into_json();
        let prepared = request
            .prepared_tools
            .iter()
            .find(|tool| tool.name == call.name)
            .ok_or_else(|| DeepSeekRequestError::UndeclaredTool(call.name.clone()))?;
        prepared.validator.validate(&arguments).map_err(|source| {
            DeepSeekRequestError::InvalidToolArguments {
                tool: call.name.clone(),
                source,
            }
        })?;
        tool_calls.push(ToolCallProposal {
            call_id: MessageId::new(),
            name: call.name,
            arguments,
        });
    }
    Ok(ParsedDeepSeekV4Response {
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(parsed.content)],
            reasoning_content: (request.thinking_mode == ThinkingMode::Thinking)
                .then_some(parsed.reasoning_content),
            tool_calls,
        },
    })
}

fn render_tools(
    definitions: &[ToolDefinition],
    limits: ToolSchemaLimits,
) -> Result<RenderedTools, DeepSeekRequestError> {
    if definitions.len() > 128 {
        return Err(DeepSeekRequestError::TooManyTools);
    }
    let mut names = HashSet::with_capacity(definitions.len());
    let mut rendered = Vec::with_capacity(definitions.len());
    let mut ordered_names = Vec::with_capacity(definitions.len());
    let mut prepared_tools = Vec::with_capacity(definitions.len());
    for definition in definitions {
        if !names.insert(definition.name.clone()) {
            return Err(DeepSeekRequestError::DuplicateTool(definition.name.clone()));
        }
        let validator =
            ToolSchemaValidator::compile(&definition.input_schema, limits).map_err(|source| {
                DeepSeekRequestError::InvalidToolSchema {
                    tool: definition.name.clone(),
                    source,
                }
            })?;
        let function = object([
            ("name", OrderedValue::String(definition.name.clone())),
            (
                "description",
                OrderedValue::String(definition.description.clone()),
            ),
            ("parameters", ordered_from_json(&definition.input_schema)),
        ]);
        rendered.push(object([
            ("type", OrderedValue::String("function".to_owned())),
            ("function", function),
        ]));
        ordered_names.push(definition.name.clone());
        prepared_tools.push(PreparedTool {
            name: definition.name.clone(),
            validator,
        });
    }
    Ok(RenderedTools {
        schemas: rendered,
        names: ordered_names,
        prepared: prepared_tools,
    })
}

fn render_message(
    message: &local_ai_core::ModelMessage,
    index: usize,
    replayable_tool_names: &HashSet<&str>,
    outstanding_calls: &mut HashSet<MessageId>,
) -> Result<OrderedValue, DeepSeekRequestError> {
    match message.role {
        ModelRole::System | ModelRole::User => {
            if message.reasoning_content.is_some() || !message.tool_calls.is_empty() {
                return Err(DeepSeekRequestError::UnsupportedContent {
                    index,
                    role: message.role,
                });
            }
            Ok(object([
                (
                    "role",
                    OrderedValue::String(role_name(message.role).to_owned()),
                ),
                (
                    "content",
                    OrderedValue::String(text_content(message, index)?),
                ),
            ]))
        }
        ModelRole::Assistant => {
            render_assistant(message, index, replayable_tool_names, outstanding_calls)
        }
        ModelRole::Tool => render_tool_result(message, index, outstanding_calls),
    }
}

fn render_assistant(
    message: &local_ai_core::ModelMessage,
    index: usize,
    replayable_tool_names: &HashSet<&str>,
    outstanding_calls: &mut HashSet<MessageId>,
) -> Result<OrderedValue, DeepSeekRequestError> {
    let mut rendered = OrderedMap::new();
    rendered.insert(
        "role".to_owned(),
        OrderedValue::String("assistant".to_owned()),
    );
    rendered.insert(
        "content".to_owned(),
        OrderedValue::String(text_content(message, index)?),
    );
    if let Some(reasoning) = &message.reasoning_content {
        rendered.insert(
            "reasoning_content".to_owned(),
            OrderedValue::String(reasoning.clone()),
        );
    }
    if !message.tool_calls.is_empty() {
        let mut calls = Vec::with_capacity(message.tool_calls.len());
        for call in &message.tool_calls {
            if !replayable_tool_names.contains(call.name.as_str()) {
                return Err(DeepSeekRequestError::UndeclaredTool(call.name.clone()));
            }
            if !outstanding_calls.insert(call.call_id) {
                return Err(DeepSeekRequestError::DuplicateToolCall(call.call_id));
            }
            let arguments = serde_json::to_string(&call.arguments)
                .map_err(|error| DeepSeekRequestError::Json(error.to_string()))?;
            calls.push(object([
                ("id", OrderedValue::String(call.call_id.to_string())),
                ("type", OrderedValue::String("function".to_owned())),
                (
                    "function",
                    object([
                        ("name", OrderedValue::String(call.name.clone())),
                        ("arguments", OrderedValue::String(arguments)),
                    ]),
                ),
            ]));
        }
        rendered.insert("tool_calls".to_owned(), OrderedValue::Array(calls));
    }
    Ok(OrderedValue::Object(rendered))
}

fn validate_historical_tool_names<'a>(
    names: &'a [String],
    messages: &[ModelMessage],
) -> Result<HashSet<&'a str>, DeepSeekRequestError> {
    if names.len() > 128 {
        return Err(DeepSeekRequestError::TooManyHistoricalToolNames);
    }
    let mut validated = HashSet::with_capacity(names.len());
    for name in names {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(DeepSeekRequestError::InvalidHistoricalToolName(
                name.clone(),
            ));
        }
        if !validated.insert(name.as_str()) {
            return Err(DeepSeekRequestError::DuplicateHistoricalToolName(
                name.clone(),
            ));
        }
    }
    let present = messages
        .iter()
        .flat_map(|message| &message.tool_calls)
        .map(|call| call.name.as_str())
        .collect::<HashSet<_>>();
    for name in names {
        if !present.contains(name.as_str()) {
            return Err(DeepSeekRequestError::HistoricalToolNameAbsent(name.clone()));
        }
    }
    Ok(validated)
}

fn render_tool_result(
    message: &local_ai_core::ModelMessage,
    index: usize,
    outstanding_calls: &mut HashSet<MessageId>,
) -> Result<OrderedValue, DeepSeekRequestError> {
    if message.reasoning_content.is_some() || !message.tool_calls.is_empty() {
        return Err(DeepSeekRequestError::UnsupportedContent {
            index,
            role: message.role,
        });
    }
    let [ContentPart::ToolResult { call_id, result }] = message.content.as_slice() else {
        return Err(DeepSeekRequestError::UnsupportedContent {
            index,
            role: message.role,
        });
    };
    if !outstanding_calls.remove(call_id) {
        return Err(DeepSeekRequestError::UnknownToolResult(*call_id));
    }
    let content = serde_json::to_string(result)
        .map_err(|error| DeepSeekRequestError::Json(error.to_string()))?;
    Ok(object([
        ("role", OrderedValue::String("tool".to_owned())),
        ("tool_call_id", OrderedValue::String(call_id.to_string())),
        ("content", OrderedValue::String(content)),
    ]))
}

fn text_content(
    message: &local_ai_core::ModelMessage,
    index: usize,
) -> Result<String, DeepSeekRequestError> {
    let mut text = String::new();
    for part in &message.content {
        match part {
            ContentPart::Text(part) => text.push_str(part),
            ContentPart::Image { .. } | ContentPart::Video { .. } => {
                return Err(DeepSeekRequestError::MultimodalUnsupported);
            }
            ContentPart::ToolResult { .. } => {
                return Err(DeepSeekRequestError::UnsupportedContent {
                    index,
                    role: message.role,
                });
            }
        }
    }
    Ok(text)
}

const fn role_name(role: ModelRole) -> &'static str {
    match role {
        ModelRole::System => "system",
        ModelRole::User => "user",
        ModelRole::Assistant => "assistant",
        ModelRole::Tool => "tool",
    }
}

fn ordered_from_json(value: &Value) -> OrderedValue {
    match value {
        Value::Null => OrderedValue::Null,
        Value::Bool(value) => OrderedValue::Bool(*value),
        Value::Number(value) => OrderedValue::Number(value.clone()),
        Value::String(value) => OrderedValue::String(value.clone()),
        Value::Array(values) => OrderedValue::Array(values.iter().map(ordered_from_json).collect()),
        Value::Object(values) => OrderedValue::Object(
            values
                .iter()
                .map(|(key, value)| (key.clone(), ordered_from_json(value)))
                .collect(),
        ),
    }
}

fn object<const N: usize>(entries: [(&str, OrderedValue); N]) -> OrderedValue {
    OrderedValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}
