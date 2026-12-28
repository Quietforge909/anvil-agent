//! Experimental byte-level `DeepSeek` V4 prompt and completion codec.

use indexmap::IndexMap;
pub use local_ai_core::ReasoningEffort;
use local_ai_core::Sha256Digest;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Number, Value as JsonValue};
use std::collections::HashSet;
use std::fmt;
use thiserror::Error;

pub type OrderedMap = IndexMap<String, OrderedValue>;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum OrderedValue {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Self>),
    Object(OrderedMap),
}

struct OrderedValueVisitor;

impl<'de> Visitor<'de> for OrderedValueVisitor {
    type Value = OrderedValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(OrderedValue::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(OrderedValue::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(OrderedValue::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(OrderedValue::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(OrderedValue::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        Number::from_f64(value)
            .map(OrderedValue::Number)
            .ok_or_else(|| E::custom("JSON numbers must be finite"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(OrderedValue::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(OrderedValue::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::with_capacity(sequence.size_hint().unwrap_or(0));
        while let Some(value) = sequence.next_element()? {
            values.push(value);
        }
        Ok(OrderedValue::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut values = OrderedMap::with_capacity(access.size_hint().unwrap_or(0));
        while let Some(key) = access.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom(format_args!(
                    "duplicate JSON object key {key:?}"
                )));
            }
            values.insert(key, access.next_value()?);
        }
        Ok(OrderedValue::Object(values))
    }
}

impl<'de> Deserialize<'de> for OrderedValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(OrderedValueVisitor)
    }
}

impl OrderedValue {
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.as_object().and_then(|object| object.get(key))
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Self> {
        self.as_object_mut().and_then(|object| object.get_mut(key))
    }

    #[must_use]
    pub fn as_object(&self) -> Option<&OrderedMap> {
        match self {
            Self::Object(value) => Some(value),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_object_mut(&mut self) -> Option<&mut OrderedMap> {
        match self {
            Self::Object(value) => Some(value),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&Vec<Self>> {
        match self {
            Self::Array(value) => Some(value),
            _ => None,
        }
    }

    fn as_array_mut(&mut self) -> Option<&mut Vec<Self>> {
        match self {
            Self::Array(value) => Some(value),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    fn is_string(&self) -> bool {
        matches!(self, Self::String(_))
    }

    #[must_use]
    pub fn into_json(self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(value) => JsonValue::Bool(value),
            Self::Number(value) => JsonValue::Number(value),
            Self::String(value) => JsonValue::String(value),
            Self::Array(values) => {
                JsonValue::Array(values.into_iter().map(Self::into_json).collect())
            }
            Self::Object(values) => JsonValue::Object(
                values
                    .into_iter()
                    .map(|(key, value)| (key, value.into_json()))
                    .collect(),
            ),
        }
    }
}

pub const BOS: &str = "<｜begin▁of▁sentence｜>";
pub const EOS: &str = "<｜end▁of▁sentence｜>";
pub const USER: &str = "<｜User｜>";
pub const ASSISTANT: &str = "<｜Assistant｜>";
pub const LATEST_REMINDER: &str = "<｜latest_reminder｜>";
pub const THINK_OPEN: &str = "<think>";
pub const THINK_CLOSE: &str = "</think>";
pub const DSML: &str = "｜DSML｜";

const TOOL_CALLS_PREFIX: &str = "\n\n<｜DSML｜tool_calls";
const TOOL_CALLS_END: &str = "</｜DSML｜tool_calls>";
const INVOKE_START: &str = "<｜DSML｜invoke";
const INVOKE_END: &str = "</｜DSML｜invoke";
const PARAM_START: &str = "<｜DSML｜parameter";
const PARAM_END: &str = "/｜DSML｜parameter";
const TOOL_RESULT_OPEN: &str = "<tool_result>";
const TOOL_RESULT_CLOSE: &str = "</tool_result>";
const ACTION_TASK: &str = "<｜action｜>";
const QUERY_TASK: &str = "<｜query｜>";
const AUTHORITY_TASK: &str = "<｜authority｜>";
const DOMAIN_TASK: &str = "<｜domain｜>";
const TITLE_TASK: &str = "<｜title｜>";
const READ_URL_TASK: &str = "<｜read_url｜>";
const EXTRACTED_URL: &str = "<｜extracted_url｜>";

const TOOLS_TEMPLATE_PREFIX: &str = r#"## Tools

You have access to a set of tools to help answer the user's question. You can invoke tools by writing a "<｜DSML｜tool_calls>" block like the following:

<｜DSML｜tool_calls>
<｜DSML｜invoke name="$TOOL_NAME">
<｜DSML｜parameter name="$PARAMETER_NAME" string="true|false">$PARAMETER_VALUE</｜DSML｜parameter>
...
</｜DSML｜invoke>
<｜DSML｜invoke name="$TOOL_NAME2">
...
</｜DSML｜invoke>
</｜DSML｜tool_calls>

String parameters should be specified as is and set `string="true"`. For all other types (numbers, booleans, arrays, objects), pass the value in JSON format and set `string="false"`.

If thinking_mode is enabled (triggered by <think>), you MUST output your complete reasoning inside <think>...</think> BEFORE any tool calls or final response.

Otherwise, output directly after </think> with tool calls or final response.

### Available Tool Schemas

"#;

const TOOLS_TEMPLATE_SUFFIX: &str = "\n\nYou MUST strictly follow the above defined tool name and parameter schemas to invoke tool calls.\n";

const HIGH_REASONING: &str = "Reasoning Effort: Absolute maximum with no shortcuts permitted.\nYou MUST be very thorough in your thinking and comprehensively decompose the problem to resolve the root cause, rigorously stress-testing your logic against all potential paths, edge cases, and adversarial scenarios.\nExplicitly write out your entire deliberation process, documenting every intermediate step, considered alternative, and rejected hypothesis to ensure absolutely no assumption is left unchecked.\n\n";
const MAX_REASONING: &str = "Reasoning Effort: Beyond maximum — exhaustive, relentless, and uncompromising.\nYou MUST reason with the utmost depth and rigor, leaving absolutely nothing to chance: exhaustively decompose the problem into its most fundamental components, trace every causal chain to its root, and resolve the underlying cause rather than any surface symptom.\nDo not stop reasoning until you have independently verified the solution from multiple angles and are certain that no assumption remains unchecked and no error remains undiscovered.\n\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThinkingMode {
    Chat,
    Thinking,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RenderOptions {
    pub thinking_mode: ThinkingMode,
    pub drop_thinking: bool,
    pub add_bos: bool,
    pub reasoning_effort: ReasoningEffort,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            thinking_mode: ThinkingMode::Thinking,
            drop_thinking: true,
            add_bos: true,
            reasoning_effort: ReasoningEffort::Low,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParseLimits {
    pub max_completion_bytes: usize,
    pub max_tool_calls: usize,
    pub max_parameters_per_call: usize,
    pub max_parameter_bytes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_completion_bytes: 16 * 1024 * 1024,
            max_tool_calls: 64,
            max_parameters_per_call: 256,
            max_parameter_bytes: 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedToolCall {
    pub name: String,
    pub arguments: OrderedValue,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedCompletion {
    pub content: String,
    pub reasoning_content: String,
    pub tool_calls: Vec<ParsedToolCall>,
}

#[derive(Debug, Error, PartialEq)]
pub enum CodecError {
    #[error("message list must not be empty")]
    EmptyMessages,
    #[error("message {index} is not an object")]
    InvalidMessage { index: usize },
    #[error("message {index} has unsupported role {role:?}")]
    UnsupportedRole { index: usize, role: String },
    #[error("message {index} field {field} must be a string")]
    InvalidStringField { index: usize, field: &'static str },
    #[error("message {index} has invalid task {task:?}")]
    InvalidTask { index: usize, task: String },
    #[error("message {index} has invalid tools or tool calls")]
    InvalidTools { index: usize },
    #[error("reserved model token appears in untrusted field {field}")]
    ReservedToken { field: &'static str },
    #[error("tool name or parameter name is invalid")]
    InvalidName,
    #[error("tool arguments must decode to a JSON object")]
    ArgumentsNotObject,
    #[error("completion exceeds its byte limit")]
    CompletionTooLarge,
    #[error("malformed DeepSeek V4 completion: {0}")]
    Malformed(&'static str),
    #[error(
        "malformed DeepSeek V4 completion: invalid tool name attribute \
         (bytes={bytes}, sha256={sha256}, leading_ascii_whitespace={leading_ascii_whitespace}, \
         trailing_ascii_whitespace={trailing_ascii_whitespace}, contains_name_attribute={contains_name_attribute}, \
         ends_quote={ends_quote}, ends_quote_lf={ends_quote_lf}, ends_quote_crlf={ends_quote_crlf})"
    )]
    MalformedToolNameAttribute {
        bytes: usize,
        sha256: String,
        leading_ascii_whitespace: usize,
        trailing_ascii_whitespace: usize,
        contains_name_attribute: bool,
        ends_quote: bool,
        ends_quote_lf: bool,
        ends_quote_crlf: bool,
    },
    #[error("tool call exceeds configured limits")]
    ToolLimit,
    #[error("duplicate tool parameter {0:?}")]
    DuplicateParameter(String),
    #[error("model proposed undeclared tool {0:?}")]
    UndeclaredTool(String),
    #[error("tool parameter is invalid JSON: {0}")]
    InvalidJson(String),
}

/// Render official V4 message JSON into the checkpoint's native prompt text.
///
/// # Errors
///
/// Returns [`CodecError`] when messages, tools, tasks, or embedded native
/// tokens violate the checked prompt contract.
pub fn encode_messages(
    messages: &[OrderedValue],
    options: RenderOptions,
) -> Result<String, CodecError> {
    if messages.is_empty() {
        return Err(CodecError::EmptyMessages);
    }
    validate_messages(messages)?;
    let mut full_messages = merge_tool_messages(messages)?;
    sort_tool_results_by_call_order(&mut full_messages);

    let effective_drop = options.drop_thinking
        && !full_messages.iter().any(|message| {
            message
                .get("tools")
                .and_then(OrderedValue::as_array)
                .is_some_and(|tools| !tools.is_empty())
        });
    if options.thinking_mode == ThinkingMode::Thinking && effective_drop {
        full_messages = drop_thinking_messages(&full_messages);
    }

    let mut prompt = String::new();
    if options.add_bos {
        prompt.push_str(BOS);
    }
    for index in 0..full_messages.len() {
        render_message(
            index,
            &full_messages,
            options.thinking_mode,
            effective_drop,
            options.reasoning_effort,
            &mut prompt,
        )?;
    }
    Ok(prompt)
}

/// Strictly parse one complete V4 assistant continuation.
///
/// # Errors
///
/// Returns [`CodecError`] for malformed, truncated, oversized, injected, or
/// undeclared tool output. No malformed action is repaired or partially used.
pub fn parse_completion(
    text: &str,
    thinking_mode: ThinkingMode,
    declared_tools: &[&str],
    limits: ParseLimits,
) -> Result<ParsedCompletion, CodecError> {
    if text.len() > limits.max_completion_bytes {
        return Err(CodecError::CompletionTooLarge);
    }
    let mut index = 0;
    let reasoning_content = if thinking_mode == ThinkingMode::Thinking {
        let (next, content, stop) = read_until_stop(index, text, &[THINK_CLOSE, TOOL_CALLS_PREFIX]);
        if stop != Some(THINK_CLOSE) {
            return Err(CodecError::Malformed("missing thinking terminator"));
        }
        index = next;
        content.to_owned()
    } else {
        String::new()
    };

    let (next, content, stop) = read_until_stop(index, text, &[EOS, TOOL_CALLS_PREFIX]);
    let summary_content = content.to_owned();
    index = next;
    let tool_calls = if stop == Some(TOOL_CALLS_PREFIX) {
        let (next, calls) = parse_tool_calls(index, text, declared_tools, limits)?;
        index = next;
        let (next, trailing, stop) = read_until_stop(index, text, &[EOS]);
        if !trailing.is_empty() || stop != Some(EOS) {
            return Err(CodecError::Malformed(
                "content follows tool-call block or EOS is missing",
            ));
        }
        index = next;
        calls
    } else if stop == Some(EOS) {
        Vec::new()
    } else {
        return Err(CodecError::Malformed("missing end-of-sentence token"));
    };

    if index != text.len() {
        return Err(CodecError::Malformed(
            "unexpected content after end-of-sentence token",
        ));
    }
    validate_plain_text(&summary_content, "assistant content")?;
    validate_plain_text(&reasoning_content, "assistant reasoning")?;
    Ok(ParsedCompletion {
        content: summary_content,
        reasoning_content,
        tool_calls,
    })
}

fn validate_messages(messages: &[OrderedValue]) -> Result<(), CodecError> {
    for (index, message) in messages.iter().enumerate() {
        let object = message
            .as_object()
            .ok_or(CodecError::InvalidMessage { index })?;
        let role = string_field(object, "role", index)?.unwrap_or_default();
        if !matches!(
            role,
            "system" | "developer" | "user" | "assistant" | "tool" | "latest_reminder"
        ) {
            return Err(CodecError::UnsupportedRole {
                index,
                role: role.to_owned(),
            });
        }
        for field in ["content", "reasoning_content", "tool_call_id"] {
            if let Some(value) = object.get(field)
                && !value.is_null()
                && !value.is_string()
            {
                return Err(CodecError::InvalidStringField { index, field });
            }
            if let Some(value) = object.get(field).and_then(OrderedValue::as_str) {
                validate_plain_text(value, field)?;
            }
        }
        if let Some(task) = object.get("task") {
            let task = task.as_str().ok_or(CodecError::InvalidStringField {
                index,
                field: "task",
            })?;
            if !matches!(
                task,
                "action" | "query" | "authority" | "domain" | "title" | "read_url"
            ) {
                return Err(CodecError::InvalidTask {
                    index,
                    task: task.to_owned(),
                });
            }
        }
        validate_tools(object, index)?;
    }
    Ok(())
}

fn validate_tools(object: &OrderedMap, index: usize) -> Result<(), CodecError> {
    if let Some(tools) = object.get("tools") {
        let tools = tools.as_array().ok_or(CodecError::InvalidTools { index })?;
        for tool in tools {
            let function = tool
                .get("function")
                .and_then(OrderedValue::as_object)
                .ok_or(CodecError::InvalidTools { index })?;
            let name = function
                .get("name")
                .and_then(OrderedValue::as_str)
                .ok_or(CodecError::InvalidTools { index })?;
            validate_name(name)?;
            validate_json_text(tool, "tool schema")?;
        }
    }
    if let Some(calls) = object.get("tool_calls") {
        let calls = calls.as_array().ok_or(CodecError::InvalidTools { index })?;
        for call in calls {
            let function = call
                .get("function")
                .and_then(OrderedValue::as_object)
                .ok_or(CodecError::InvalidTools { index })?;
            let name = function
                .get("name")
                .and_then(OrderedValue::as_str)
                .ok_or(CodecError::InvalidTools { index })?;
            validate_name(name)?;
            if !function
                .get("arguments")
                .is_some_and(OrderedValue::is_string)
            {
                return Err(CodecError::InvalidTools { index });
            }
            let arguments: OrderedValue = serde_json::from_str(
                function
                    .get("arguments")
                    .and_then(OrderedValue::as_str)
                    .expect("validated as a string"),
            )
            .map_err(|error| CodecError::InvalidJson(error.to_string()))?;
            validate_json_text(&arguments, "tool argument")?;
        }
    }
    Ok(())
}

fn merge_tool_messages(messages: &[OrderedValue]) -> Result<Vec<OrderedValue>, CodecError> {
    let mut merged: Vec<OrderedValue> = Vec::with_capacity(messages.len());
    for (index, message) in messages.iter().enumerate() {
        let object = message
            .as_object()
            .ok_or(CodecError::InvalidMessage { index })?;
        let role = object
            .get("role")
            .and_then(OrderedValue::as_str)
            .unwrap_or_default();
        if role == "tool" {
            let tool_block = object_value([
                ("type", OrderedValue::String("tool_result".to_owned())),
                (
                    "tool_use_id",
                    OrderedValue::String(
                        object
                            .get("tool_call_id")
                            .and_then(OrderedValue::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    ),
                ),
                (
                    "content",
                    OrderedValue::String(
                        object
                            .get("content")
                            .and_then(OrderedValue::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    ),
                ),
            ]);
            if let Some(last) = merged.last_mut()
                && last.get("role").and_then(OrderedValue::as_str) == Some("user")
                && let Some(blocks) = last
                    .get_mut("content_blocks")
                    .and_then(OrderedValue::as_array_mut)
            {
                blocks.push(tool_block);
            } else {
                merged.push(object_value([
                    ("role", OrderedValue::String("user".to_owned())),
                    ("content_blocks", OrderedValue::Array(vec![tool_block])),
                ]));
            }
        } else if role == "user" {
            let content = object
                .get("content")
                .and_then(OrderedValue::as_str)
                .unwrap_or_default();
            let text_block = object_value([
                ("type", OrderedValue::String("text".to_owned())),
                ("text", OrderedValue::String(content.to_owned())),
            ]);
            if let Some(last) = merged.last_mut()
                && last.get("role").and_then(OrderedValue::as_str) == Some("user")
                && last.get("task").is_none()
                && let Some(blocks) = last
                    .get_mut("content_blocks")
                    .and_then(OrderedValue::as_array_mut)
            {
                blocks.push(text_block);
            } else {
                let mut new_message = OrderedMap::new();
                new_message.insert("role".to_owned(), OrderedValue::String("user".to_owned()));
                new_message.insert(
                    "content".to_owned(),
                    OrderedValue::String(content.to_owned()),
                );
                new_message.insert(
                    "content_blocks".to_owned(),
                    OrderedValue::Array(vec![text_block]),
                );
                for key in ["task", "wo_eos", "mask"] {
                    if let Some(value) = object.get(key) {
                        new_message.insert(key.to_owned(), value.clone());
                    }
                }
                merged.push(OrderedValue::Object(new_message));
            }
        } else {
            merged.push(message.clone());
        }
    }
    Ok(merged)
}

fn sort_tool_results_by_call_order(messages: &mut [OrderedValue]) {
    let mut order = std::collections::HashMap::<String, usize>::new();
    for message in messages {
        let role = message.get("role").and_then(OrderedValue::as_str);
        if role == Some("assistant") {
            if let Some(calls) = message.get("tool_calls").and_then(OrderedValue::as_array) {
                order.clear();
                for (index, call) in calls.iter().enumerate() {
                    let id = call.get("id").and_then(OrderedValue::as_str).or_else(|| {
                        call.get("function")
                            .and_then(|function| function.get("id"))
                            .and_then(OrderedValue::as_str)
                    });
                    if let Some(id) = id {
                        order.insert(id.to_owned(), index);
                    }
                }
            }
        } else if role == Some("user")
            && let Some(blocks) = message
                .get_mut("content_blocks")
                .and_then(OrderedValue::as_array_mut)
        {
            let mut tools = blocks
                .iter()
                .filter(|block| {
                    block.get("type").and_then(OrderedValue::as_str) == Some("tool_result")
                })
                .cloned()
                .collect::<Vec<_>>();
            if tools.len() > 1 && !order.is_empty() {
                tools.sort_by_key(|block| {
                    block
                        .get("tool_use_id")
                        .and_then(OrderedValue::as_str)
                        .and_then(|id| order.get(id))
                        .copied()
                        .unwrap_or(0)
                });
                let mut tools = tools.into_iter();
                for block in blocks {
                    if block.get("type").and_then(OrderedValue::as_str) == Some("tool_result") {
                        *block = tools.next().expect("tool count is unchanged");
                    }
                }
            }
        }
    }
}

fn drop_thinking_messages(messages: &[OrderedValue]) -> Vec<OrderedValue> {
    let last_user = find_last_user_index(messages);
    let mut result = Vec::with_capacity(messages.len());
    for (index, message) in messages.iter().enumerate() {
        let role = message
            .get("role")
            .and_then(OrderedValue::as_str)
            .unwrap_or_default();
        if matches!(
            role,
            "user" | "system" | "tool" | "latest_reminder" | "direct_search_results"
        ) || index >= last_user
        {
            result.push(message.clone());
        } else if role == "assistant" {
            let mut message = message.clone();
            if let Some(object) = message.as_object_mut() {
                object.shift_remove("reasoning_content");
            }
            result.push(message);
        }
    }
    result
}

fn render_message(
    index: usize,
    messages: &[OrderedValue],
    thinking_mode: ThinkingMode,
    drop_thinking: bool,
    reasoning_effort: ReasoningEffort,
    prompt: &mut String,
) -> Result<(), CodecError> {
    let message = messages[index]
        .as_object()
        .ok_or(CodecError::InvalidMessage { index })?;
    let role = message
        .get("role")
        .and_then(OrderedValue::as_str)
        .unwrap_or_default();
    if index == 0 && thinking_mode == ThinkingMode::Thinking {
        prompt.push_str(match reasoning_effort {
            ReasoningEffort::Low => "",
            ReasoningEffort::High => HIGH_REASONING,
            ReasoningEffort::Max => MAX_REASONING,
        });
    }

    render_message_body(
        message,
        messages,
        index,
        thinking_mode,
        drop_thinking,
        prompt,
    )?;

    let next_is_non_transition = messages.get(index + 1).is_some_and(|next| {
        !matches!(
            next.get("role").and_then(OrderedValue::as_str),
            Some("assistant" | "latest_reminder")
        )
    });
    if next_is_non_transition {
        return Ok(());
    }

    if let Some(task) = message.get("task").and_then(OrderedValue::as_str) {
        let token = task_token(task).ok_or_else(|| CodecError::InvalidTask {
            index,
            task: task.to_owned(),
        })?;
        if task == "action" {
            prompt.push_str(ASSISTANT);
            prompt.push_str(if thinking_mode == ThinkingMode::Thinking {
                THINK_OPEN
            } else {
                THINK_CLOSE
            });
        }
        prompt.push_str(token);
    } else if matches!(role, "user" | "developer") {
        prompt.push_str(ASSISTANT);
        if thinking_mode == ThinkingMode::Thinking
            && (!drop_thinking || index >= find_last_user_index(messages))
        {
            prompt.push_str(THINK_OPEN);
        } else {
            prompt.push_str(THINK_CLOSE);
        }
    }
    Ok(())
}

fn render_message_body(
    message: &OrderedMap,
    messages: &[OrderedValue],
    index: usize,
    thinking_mode: ThinkingMode,
    drop_thinking: bool,
    prompt: &mut String,
) -> Result<(), CodecError> {
    let role = message
        .get("role")
        .and_then(OrderedValue::as_str)
        .unwrap_or_default();
    let content = message
        .get("content")
        .and_then(OrderedValue::as_str)
        .unwrap_or_default();
    match role {
        "system" => {
            prompt.push_str(content);
            render_tools_and_format(message, prompt, index)?;
        }
        "developer" => {
            if content.is_empty() {
                return Err(CodecError::InvalidStringField {
                    index,
                    field: "content",
                });
            }
            prompt.push_str(USER);
            prompt.push_str(content);
            render_tools_and_format(message, prompt, index)?;
        }
        "user" => {
            prompt.push_str(USER);
            if let Some(blocks) = message
                .get("content_blocks")
                .and_then(OrderedValue::as_array)
            {
                for (part_index, block) in blocks.iter().enumerate() {
                    if part_index != 0 {
                        prompt.push_str("\n\n");
                    }
                    match block.get("type").and_then(OrderedValue::as_str) {
                        Some("text") => prompt.push_str(
                            block
                                .get("text")
                                .and_then(OrderedValue::as_str)
                                .unwrap_or_default(),
                        ),
                        Some("tool_result") => {
                            prompt.push_str("<tool_result>");
                            prompt.push_str(
                                block
                                    .get("content")
                                    .and_then(OrderedValue::as_str)
                                    .unwrap_or_default(),
                            );
                            prompt.push_str("</tool_result>");
                        }
                        _ => return Err(CodecError::InvalidMessage { index }),
                    }
                }
            } else {
                prompt.push_str(content);
            }
        }
        "latest_reminder" => {
            prompt.push_str(LATEST_REMINDER);
            prompt.push_str(content);
        }
        "assistant" => render_assistant(
            message,
            messages,
            index,
            thinking_mode,
            drop_thinking,
            prompt,
        )?,
        _ => {
            return Err(CodecError::UnsupportedRole {
                index,
                role: role.to_owned(),
            });
        }
    }
    Ok(())
}

fn render_assistant(
    message: &OrderedMap,
    messages: &[OrderedValue],
    index: usize,
    thinking_mode: ThinkingMode,
    drop_thinking: bool,
    prompt: &mut String,
) -> Result<(), CodecError> {
    let previous_has_task = index > 0 && messages[index - 1].get("task").is_some();
    if thinking_mode == ThinkingMode::Thinking
        && !previous_has_task
        && (!drop_thinking || index > find_last_user_index(messages))
    {
        prompt.push_str(
            message
                .get("reasoning_content")
                .and_then(OrderedValue::as_str)
                .unwrap_or_default(),
        );
        prompt.push_str(THINK_CLOSE);
    }
    prompt.push_str(
        message
            .get("content")
            .and_then(OrderedValue::as_str)
            .unwrap_or_default(),
    );
    if let Some(calls) = message.get("tool_calls").and_then(OrderedValue::as_array)
        && !calls.is_empty()
    {
        render_tool_calls(calls, prompt)?;
    }
    if !message
        .get("wo_eos")
        .and_then(OrderedValue::as_bool)
        .unwrap_or(false)
    {
        prompt.push_str(EOS);
    }
    Ok(())
}

fn render_tools_and_format(
    message: &OrderedMap,
    prompt: &mut String,
    index: usize,
) -> Result<(), CodecError> {
    if let Some(tools) = message.get("tools").and_then(OrderedValue::as_array)
        && !tools.is_empty()
    {
        prompt.push_str("\n\n");
        prompt.push_str(TOOLS_TEMPLATE_PREFIX);
        for (tool_index, tool) in tools.iter().enumerate() {
            if tool_index != 0 {
                prompt.push('\n');
            }
            let function = tool
                .get("function")
                .ok_or(CodecError::InvalidTools { index })?;
            prompt.push_str(&python_json(function));
        }
        prompt.push_str(TOOLS_TEMPLATE_SUFFIX);
    }
    if let Some(format) = message.get("response_format") {
        validate_json_text(format, "response format")?;
        prompt.push_str("\n\n## Response Format:\n\nYou MUST strictly adhere to the following schema to reply:\n");
        prompt.push_str(&python_json(format));
    }
    Ok(())
}

fn render_tool_calls(calls: &[OrderedValue], prompt: &mut String) -> Result<(), CodecError> {
    prompt.push_str(TOOL_CALLS_PREFIX);
    prompt.push_str(">\n");
    for (index, call) in calls.iter().enumerate() {
        if index != 0 {
            prompt.push('\n');
        }
        let function = call
            .get("function")
            .and_then(OrderedValue::as_object)
            .ok_or(CodecError::ArgumentsNotObject)?;
        let name = function
            .get("name")
            .and_then(OrderedValue::as_str)
            .ok_or(CodecError::InvalidName)?;
        validate_name(name)?;
        let arguments = function
            .get("arguments")
            .and_then(OrderedValue::as_str)
            .ok_or(CodecError::ArgumentsNotObject)?;
        let arguments: OrderedValue = serde_json::from_str(arguments)
            .map_err(|error| CodecError::InvalidJson(error.to_string()))?;
        validate_json_text(&arguments, "tool argument")?;
        let arguments = arguments
            .as_object()
            .ok_or(CodecError::ArgumentsNotObject)?;
        prompt.push_str(INVOKE_START);
        prompt.push_str(" name=\"");
        prompt.push_str(name);
        prompt.push_str("\">\n");
        for (param_index, (key, value)) in arguments.iter().enumerate() {
            if param_index != 0 {
                prompt.push('\n');
            }
            validate_name(key)?;
            prompt.push_str(PARAM_START);
            prompt.push_str(" name=\"");
            prompt.push_str(key);
            prompt.push_str("\" string=\"");
            if let Some(value) = value.as_str() {
                validate_plain_text(value, "tool argument")?;
                prompt.push_str("true\">");
                prompt.push_str(value);
            } else {
                prompt.push_str("false\">");
                prompt.push_str(&python_json(value));
            }
            prompt.push_str("</｜DSML｜parameter>");
        }
        prompt.push_str("\n</｜DSML｜invoke>");
    }
    prompt.push('\n');
    prompt.push_str(TOOL_CALLS_END);
    Ok(())
}

fn parse_tool_calls(
    mut index: usize,
    text: &str,
    declared_tools: &[&str],
    limits: ParseLimits,
) -> Result<(usize, Vec<ParsedToolCall>), CodecError> {
    let declared = declared_tools.iter().copied().collect::<HashSet<_>>();
    let mut calls = Vec::new();
    loop {
        let (next, separator, stop) = read_until_stop(index, text, &[INVOKE_START, TOOL_CALLS_END]);
        if separator != ">\n" {
            return Err(CodecError::Malformed("invalid tool-call block separator"));
        }
        index = next;
        if stop == Some(TOOL_CALLS_END) {
            if calls.is_empty() {
                return Err(CodecError::Malformed("empty tool-call block"));
            }
            return Ok((index, calls));
        }
        if stop != Some(INVOKE_START) {
            return Err(CodecError::Malformed("unterminated tool-call block"));
        }
        if calls.len() >= limits.max_tool_calls {
            return Err(CodecError::ToolLimit);
        }

        let (next, name_content, stop) = read_until_stop(index, text, &[PARAM_START, INVOKE_END]);
        let name = parse_name_attribute(name_content)?;
        validate_name(name)?;
        if !declared.contains(name) {
            return Err(CodecError::UndeclaredTool(name.to_owned()));
        }
        index = next;
        let mut arguments = OrderedMap::new();
        let mut current_stop = stop;
        while current_stop == Some(PARAM_START) {
            if arguments.len() >= limits.max_parameters_per_call {
                return Err(CodecError::ToolLimit);
            }
            let (next, parameter, stop) = read_until_stop(index, text, &[PARAM_END]);
            if parameter.len() > limits.max_parameter_bytes || stop != Some(PARAM_END) {
                return Err(CodecError::ToolLimit);
            }
            let (name, is_string, raw_value) = parse_parameter(parameter)?;
            validate_name(name)?;
            if arguments.contains_key(name) {
                return Err(CodecError::DuplicateParameter(name.to_owned()));
            }
            let value = if is_string {
                validate_plain_text(raw_value, "tool argument")?;
                OrderedValue::String(raw_value.to_owned())
            } else {
                let value = serde_json::from_str(raw_value)
                    .map_err(|error| CodecError::InvalidJson(error.to_string()))?;
                validate_json_text(&value, "tool argument")?;
                value
            };
            arguments.insert(name.to_owned(), value);
            index = next;
            let (next, separator, stop) = read_until_stop(index, text, &[PARAM_START, INVOKE_END]);
            if separator != ">\n" {
                return Err(CodecError::Malformed("invalid parameter terminator"));
            }
            index = next;
            current_stop = stop;
        }
        if current_stop != Some(INVOKE_END) {
            return Err(CodecError::Malformed("unterminated tool invocation"));
        }
        calls.push(ParsedToolCall {
            name: name.to_owned(),
            arguments: OrderedValue::Object(arguments),
        });
    }
}

fn parse_name_attribute(content: &str) -> Result<&str, CodecError> {
    if let Some(name) = content
        .trim_start_matches(|character: char| character.is_ascii_whitespace())
        .strip_prefix("name=\"")
        .and_then(|value| {
            value
                .strip_suffix("\">\n")
                .or_else(|| value.strip_suffix("\">\n\n"))
        })
    {
        return Ok(name);
    }
    Err(CodecError::MalformedToolNameAttribute {
        bytes: content.len(),
        sha256: Sha256Digest::hash(content.as_bytes()).to_hex(),
        leading_ascii_whitespace: content.bytes().take_while(u8::is_ascii_whitespace).count(),
        trailing_ascii_whitespace: content
            .bytes()
            .rev()
            .take_while(u8::is_ascii_whitespace)
            .count(),
        contains_name_attribute: content.contains("name=\""),
        ends_quote: content.ends_with("\">"),
        ends_quote_lf: content.ends_with("\">\n"),
        ends_quote_crlf: content.ends_with("\">\r\n"),
    })
}

fn parse_parameter(content: &str) -> Result<(&str, bool, &str), CodecError> {
    let content = content
        .strip_prefix(" name=\"")
        .ok_or(CodecError::Malformed("invalid parameter name attribute"))?;
    let (name, content) = content
        .split_once("\" string=\"")
        .ok_or(CodecError::Malformed("invalid parameter string attribute"))?;
    let (flag, raw_value) = content
        .split_once("\">")
        .ok_or(CodecError::Malformed("invalid parameter value"))?;
    let is_string = match flag {
        "true" => true,
        "false" => false,
        _ => return Err(CodecError::Malformed("invalid parameter string flag")),
    };
    let raw_value = raw_value
        .strip_suffix('<')
        .ok_or(CodecError::Malformed("invalid parameter closing tag"))?;
    Ok((name, is_string, raw_value))
}

fn read_until_stop<'a>(
    index: usize,
    text: &'a str,
    stops: &[&'static str],
) -> (usize, &'a str, Option<&'static str>) {
    let mut found = None;
    for stop in stops {
        if let Some(relative) = text[index..].find(stop) {
            let position = index + relative;
            if found.is_none_or(|(prior, _)| position < prior) {
                found = Some((position, *stop));
            }
        }
    }
    if let Some((position, stop)) = found {
        (position + stop.len(), &text[index..position], Some(stop))
    } else {
        (text.len(), &text[index..], None)
    }
}

fn string_field<'a>(
    object: &'a OrderedMap,
    field: &'static str,
    index: usize,
) -> Result<Option<&'a str>, CodecError> {
    object
        .get(field)
        .map(|value| {
            value
                .as_str()
                .ok_or(CodecError::InvalidStringField { index, field })
        })
        .transpose()
}

fn validate_plain_text(value: &str, field: &'static str) -> Result<(), CodecError> {
    if [
        BOS,
        EOS,
        USER,
        ASSISTANT,
        LATEST_REMINDER,
        THINK_OPEN,
        THINK_CLOSE,
        DSML,
        TOOL_RESULT_OPEN,
        TOOL_RESULT_CLOSE,
        ACTION_TASK,
        QUERY_TASK,
        AUTHORITY_TASK,
        DOMAIN_TASK,
        TITLE_TASK,
        READ_URL_TASK,
        EXTRACTED_URL,
    ]
    .iter()
    .any(|token| value.contains(token))
    {
        return Err(CodecError::ReservedToken { field });
    }
    Ok(())
}

fn validate_json_text(value: &OrderedValue, field: &'static str) -> Result<(), CodecError> {
    match value {
        OrderedValue::String(value) => validate_plain_text(value, field),
        OrderedValue::Array(values) => values
            .iter()
            .try_for_each(|value| validate_json_text(value, field)),
        OrderedValue::Object(values) => values.iter().try_for_each(|(key, value)| {
            validate_plain_text(key, field)?;
            validate_json_text(value, field)
        }),
        OrderedValue::Null | OrderedValue::Bool(_) | OrderedValue::Number(_) => Ok(()),
    }
}

fn validate_name(value: &str) -> Result<(), CodecError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(CodecError::InvalidName);
    }
    Ok(())
}

fn find_last_user_index(messages: &[OrderedValue]) -> usize {
    messages
        .iter()
        .rposition(|message| {
            matches!(
                message.get("role").and_then(OrderedValue::as_str),
                Some("user" | "developer")
            )
        })
        .unwrap_or(usize::MAX)
}

fn task_token(task: &str) -> Option<&'static str> {
    match task {
        "action" => Some(ACTION_TASK),
        "query" => Some(QUERY_TASK),
        "authority" => Some(AUTHORITY_TASK),
        "domain" => Some(DOMAIN_TASK),
        "title" => Some(TITLE_TASK),
        "read_url" => Some(READ_URL_TASK),
        _ => None,
    }
}

fn object_value<const N: usize>(entries: [(&str, OrderedValue); N]) -> OrderedValue {
    OrderedValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn python_json(value: &OrderedValue) -> String {
    match value {
        OrderedValue::Null
        | OrderedValue::Bool(_)
        | OrderedValue::Number(_)
        | OrderedValue::String(_) => {
            serde_json::to_string(value).expect("serializing a JSON value cannot fail")
        }
        OrderedValue::Array(values) => {
            let values = values
                .iter()
                .map(python_json)
                .collect::<Vec<_>>()
                .join(", ");
            format!("[{values}]")
        }
        OrderedValue::Object(values) => {
            let values = values
                .iter()
                .map(|(key, value)| {
                    let key =
                        serde_json::to_string(key).expect("serializing a JSON string cannot fail");
                    format!("{key}: {}", python_json(value))
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("{{{values}}}")
        }
    }
}
