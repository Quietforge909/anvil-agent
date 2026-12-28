use local_ai_core::{
    ContentPart, FinishReason, MessageId, ModelAdapter, ModelIdentity, ModelMessage, ModelRequest,
    ModelResponse, ModelRole, ReasoningEffort, SamplingParameters, SessionId, ToolCallProposal,
    ToolDefinition, ToolSchemaLimits, ToolSchemaValidator,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

const MAX_SCENARIO_TEXT_BYTES: usize = 1024 * 1024;
const MAX_SCENARIO_STEPS: usize = 64;
const MAX_MODEL_TURNS: u16 = 128;
const MAX_OUTPUT_TOKENS: u32 = 1_048_576;
const MAX_CONTEXT_TOKENS: u32 = 4_194_304;

/// Exact resource bounds for one model-only qualification scenario.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelQualificationLimits {
    pub max_model_turns: u16,
    pub max_tool_calls: u16,
    pub max_output_tokens_per_turn: u32,
    pub context_budget_tokens: u32,
}

impl Default for ModelQualificationLimits {
    fn default() -> Self {
        Self {
            max_model_turns: 4,
            max_tool_calls: 2,
            max_output_tokens_per_turn: 512,
            context_budget_tokens: 8_192,
        }
    }
}

/// One expected call in an ordered, in-memory virtual-tool transcript.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualToolStep {
    pub definition: ToolDefinition,
    pub expected_arguments: Value,
    pub result: Value,
}

/// Return the exact sealed lookup used by the common three-model Stage 2 gate.
#[must_use]
pub fn sealed_lookup_scenario_v1() -> ModelQualificationScenario {
    ModelQualificationScenario {
        name: "three-model-sealed-lookup-v1".to_owned(),
        system_prompt: Some(
            "This is a sealed local qualification. Follow the requested tool protocol exactly."
                .to_owned(),
        ),
        user_prompt: "Call fixture_lookup exactly once with key alpha. After its result, reply with exactly 37 and no other text."
            .to_owned(),
        expected_final_text: "37".to_owned(),
        virtual_tool_steps: vec![VirtualToolStep {
            definition: ToolDefinition {
                name: "fixture_lookup".to_owned(),
                description: "Return one deterministic value from a sealed qualification fixture."
                    .to_owned(),
                input_schema: serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {"key": {"type": "string", "const": "alpha"}},
                    "required": ["key"],
                    "additionalProperties": false
                }),
            },
            expected_arguments: serde_json::json!({"key": "alpha"}),
            result: serde_json::json!({"value": 37}),
        }],
        reasoning_effort: ReasoningEffort::Low,
        sampling: SamplingParameters::greedy(),
        limits: ModelQualificationLimits {
            max_model_turns: 3,
            max_tool_calls: 1,
            max_output_tokens_per_turn: 128,
            context_budget_tokens: 4_096,
        },
    }
}

/// A sealed model-only scenario. Its tools return fixture values and cannot
/// perform file, process, network, or controller actions.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelQualificationScenario {
    pub name: String,
    pub system_prompt: Option<String>,
    pub user_prompt: String,
    pub expected_final_text: String,
    pub virtual_tool_steps: Vec<VirtualToolStep>,
    #[serde(default)]
    pub reasoning_effort: ReasoningEffort,
    #[serde(default)]
    pub sampling: SamplingParameters,
    #[serde(default)]
    pub limits: ModelQualificationLimits,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelQualificationVerdict {
    Passed,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ModelQualificationFailure {
    InvalidScenario { detail: String },
    Cancelled,
    Adapter { detail: String },
    ResponseRequestMismatch,
    ResponseModelMismatch,
    ResponseRoleNotAssistant,
    RuntimeError,
    OutputLimit,
    ContradictoryFinishReason,
    MissingToolProposal,
    ParallelToolCalls { count: usize },
    ToolCallBudgetExceeded,
    DuplicateToolCallId { call_id: MessageId },
    UnknownTool { name: String },
    UnexpectedTool { expected: String, actual: String },
    ToolArgumentsInvalid { name: String, detail: String },
    ToolArgumentsMismatch { name: String },
    UnexpectedExtraToolCall { name: String },
    ToolSequenceIncomplete { remaining: usize },
    InvalidFinalContent,
    FinalTextMismatch,
    ModelTurnBudgetExceeded,
}

/// Complete normalized evidence from one bounded virtual-tool run.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelQualificationReport {
    pub scenario_name: String,
    pub session_id: SessionId,
    pub model: ModelIdentity,
    pub verdict: ModelQualificationVerdict,
    pub failure: Option<ModelQualificationFailure>,
    pub model_turns: u16,
    pub tool_calls: u16,
    pub transcript: Vec<ModelMessage>,
    pub responses: Vec<ModelResponse>,
}

impl ModelQualificationReport {
    #[must_use]
    pub const fn passed(&self) -> bool {
        matches!(self.verdict, ModelQualificationVerdict::Passed)
    }
}

struct PreparedScenario {
    definitions: Vec<ToolDefinition>,
    validators: HashMap<String, ToolSchemaValidator>,
}

/// Run one provider-neutral, model-only virtual-tool scenario.
///
/// The only tool observations appended by this function are values already
/// present in `scenario.virtual_tool_steps`. This function has no action
/// executor and cannot perform external effects. Adapter failures are recorded
/// once and are never retried.
#[must_use]
pub fn qualify_model_with_virtual_tools<A: ModelAdapter>(
    adapter: &mut A,
    scenario: &ModelQualificationScenario,
    cancelled: &mut dyn FnMut() -> bool,
) -> ModelQualificationReport {
    let session_id = SessionId::new();
    let report = ModelQualificationReport {
        scenario_name: scenario.name.clone(),
        session_id,
        model: adapter.identity().clone(),
        verdict: ModelQualificationVerdict::Failed,
        failure: None,
        model_turns: 0,
        tool_calls: 0,
        transcript: initial_transcript(scenario),
        responses: Vec::new(),
    };
    let prepared = match prepare_scenario(scenario) {
        Ok(prepared) => prepared,
        Err(detail) => {
            let mut report = report;
            report.failure = Some(ModelQualificationFailure::InvalidScenario { detail });
            return report;
        }
    };
    QualificationRun {
        adapter,
        scenario,
        cancelled,
        prepared,
        report,
        seen_call_ids: HashSet::new(),
        next_step: 0,
    }
    .run()
}

struct QualificationRun<'a, A> {
    adapter: &'a mut A,
    scenario: &'a ModelQualificationScenario,
    cancelled: &'a mut dyn FnMut() -> bool,
    prepared: PreparedScenario,
    report: ModelQualificationReport,
    seen_call_ids: HashSet<MessageId>,
    next_step: usize,
}

impl<A: ModelAdapter> QualificationRun<'_, A> {
    fn run(mut self) -> ModelQualificationReport {
        while self.report.model_turns < self.scenario.limits.max_model_turns {
            if (self.cancelled)() {
                return self.fail(ModelQualificationFailure::Cancelled);
            }
            let response = match self.request_model() {
                Ok(response) => response,
                Err(failure) => return self.fail(failure),
            };
            match self.handle_response(response) {
                Ok(true) => {
                    self.report.verdict = ModelQualificationVerdict::Passed;
                    return self.report;
                }
                Ok(false) => {}
                Err(failure) => return self.fail(failure),
            }
        }
        self.fail(ModelQualificationFailure::ModelTurnBudgetExceeded)
    }

    fn request_model(&mut self) -> Result<ModelResponse, ModelQualificationFailure> {
        let request = ModelRequest {
            request_id: MessageId::new(),
            session_id: self.report.session_id,
            messages: self.report.transcript.clone(),
            tools: self.prepared.definitions.clone(),
            historical_tool_names: Vec::new(),
            tool_call_constraint: None,
            output_constraint: None,
            reasoning_effort: self.scenario.reasoning_effort,
            max_reasoning_tokens: None,
            sampling: self.scenario.sampling,
            summary_reserve_tokens: 0,
            max_output_tokens: self.scenario.limits.max_output_tokens_per_turn,
            context_budget_tokens: self.scenario.limits.context_budget_tokens,
        };
        self.report.model_turns += 1;
        let response = self
            .adapter
            .infer(&request, self.cancelled)
            .map_err(|error| ModelQualificationFailure::Adapter {
                detail: bounded_detail(&error.to_string()),
            })?;
        self.report.responses.push(response.clone());
        if response.request_id != request.request_id {
            return Err(ModelQualificationFailure::ResponseRequestMismatch);
        }
        if response.model != self.report.model {
            return Err(ModelQualificationFailure::ResponseModelMismatch);
        }
        if response.message.role != ModelRole::Assistant {
            return Err(ModelQualificationFailure::ResponseRoleNotAssistant);
        }
        Ok(response)
    }

    fn handle_response(
        &mut self,
        response: ModelResponse,
    ) -> Result<bool, ModelQualificationFailure> {
        match response.finish_reason {
            FinishReason::Cancelled => Err(ModelQualificationFailure::Cancelled),
            FinishReason::RuntimeError => Err(ModelQualificationFailure::RuntimeError),
            FinishReason::OutputLimit => Err(ModelQualificationFailure::OutputLimit),
            FinishReason::Stop => self.handle_stop(response.message),
            FinishReason::ToolCalls => self.handle_tool_calls(response.message),
        }
    }

    fn handle_stop(&mut self, message: ModelMessage) -> Result<bool, ModelQualificationFailure> {
        if !message.tool_calls.is_empty() {
            return Err(ModelQualificationFailure::ContradictoryFinishReason);
        }
        if self.next_step != self.scenario.virtual_tool_steps.len() {
            return Err(ModelQualificationFailure::ToolSequenceIncomplete {
                remaining: self.scenario.virtual_tool_steps.len() - self.next_step,
            });
        }
        let final_text =
            assistant_text(&message).ok_or(ModelQualificationFailure::InvalidFinalContent)?;
        self.report.transcript.push(message);
        if final_text != self.scenario.expected_final_text {
            return Err(ModelQualificationFailure::FinalTextMismatch);
        }
        Ok(true)
    }

    fn handle_tool_calls(
        &mut self,
        message: ModelMessage,
    ) -> Result<bool, ModelQualificationFailure> {
        let [call] = message.tool_calls.as_slice() else {
            return Err(if message.tool_calls.is_empty() {
                ModelQualificationFailure::MissingToolProposal
            } else {
                ModelQualificationFailure::ParallelToolCalls {
                    count: message.tool_calls.len(),
                }
            });
        };
        self.validate_call(call)?;
        let step = &self.scenario.virtual_tool_steps[self.next_step];
        let call_id = call.call_id;
        let result = step.result.clone();
        self.report.tool_calls += 1;
        self.next_step += 1;
        self.report.transcript.push(message);
        self.report.transcript.push(ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult { call_id, result }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        });
        Ok(false)
    }

    fn validate_call(&mut self, call: &ToolCallProposal) -> Result<(), ModelQualificationFailure> {
        if self.report.tool_calls >= self.scenario.limits.max_tool_calls {
            return Err(ModelQualificationFailure::ToolCallBudgetExceeded);
        }
        if !self.seen_call_ids.insert(call.call_id) {
            return Err(ModelQualificationFailure::DuplicateToolCallId {
                call_id: call.call_id,
            });
        }
        let Some(step) = self.scenario.virtual_tool_steps.get(self.next_step) else {
            return Err(if self.prepared.validators.contains_key(&call.name) {
                ModelQualificationFailure::UnexpectedExtraToolCall {
                    name: bounded_detail(&call.name),
                }
            } else {
                ModelQualificationFailure::UnknownTool {
                    name: bounded_detail(&call.name),
                }
            });
        };
        let Some(validator) = self.prepared.validators.get(&call.name) else {
            return Err(ModelQualificationFailure::UnknownTool {
                name: bounded_detail(&call.name),
            });
        };
        if call.name != step.definition.name {
            return Err(ModelQualificationFailure::UnexpectedTool {
                expected: step.definition.name.clone(),
                actual: bounded_detail(&call.name),
            });
        }
        validator.validate(&call.arguments).map_err(|error| {
            ModelQualificationFailure::ToolArgumentsInvalid {
                name: bounded_detail(&call.name),
                detail: bounded_detail(&error.to_string()),
            }
        })?;
        if call.arguments != step.expected_arguments {
            return Err(ModelQualificationFailure::ToolArgumentsMismatch {
                name: bounded_detail(&call.name),
            });
        }
        Ok(())
    }

    fn fail(mut self, failure: ModelQualificationFailure) -> ModelQualificationReport {
        self.report.failure = Some(failure);
        self.report
    }
}

fn initial_transcript(scenario: &ModelQualificationScenario) -> Vec<ModelMessage> {
    let mut messages = Vec::with_capacity(2);
    if let Some(system_prompt) = &scenario.system_prompt {
        messages.push(text_message(ModelRole::System, system_prompt.clone()));
    }
    messages.push(text_message(ModelRole::User, scenario.user_prompt.clone()));
    messages
}

fn text_message(role: ModelRole, text: String) -> ModelMessage {
    ModelMessage {
        role,
        content: vec![ContentPart::Text(text)],
        reasoning_content: None,
        tool_calls: Vec::new(),
    }
}

fn prepare_scenario(scenario: &ModelQualificationScenario) -> Result<PreparedScenario, String> {
    validate_scenario_bounds(scenario)?;
    scenario
        .sampling
        .validate()
        .map_err(|error| error.to_string())?;
    let mut definitions = Vec::new();
    let mut validators = HashMap::new();
    let mut definition_by_name: HashMap<&str, &ToolDefinition> = HashMap::new();
    for step in &scenario.virtual_tool_steps {
        validate_tool_name(&step.definition.name)?;
        if step.definition.description.is_empty()
            || step.definition.description.len() > MAX_SCENARIO_TEXT_BYTES
        {
            return Err(format!(
                "tool {} description is empty or oversized",
                step.definition.name
            ));
        }
        if let Some(previous) = definition_by_name.get(step.definition.name.as_str()) {
            if **previous != step.definition {
                return Err(format!(
                    "tool {} has conflicting definitions",
                    step.definition.name
                ));
            }
        } else {
            let validator = ToolSchemaValidator::compile(
                &step.definition.input_schema,
                ToolSchemaLimits::default(),
            )
            .map_err(|error| format!("tool {}: {error}", step.definition.name))?;
            definition_by_name.insert(&step.definition.name, &step.definition);
            validators.insert(step.definition.name.clone(), validator);
            definitions.push(step.definition.clone());
        }
        validators
            .get(&step.definition.name)
            .ok_or_else(|| format!("tool {} validator is missing", step.definition.name))?
            .validate(&step.expected_arguments)
            .map_err(|error| format!("tool {} fixture: {error}", step.definition.name))?;
        if serde_json::to_vec(&step.result)
            .map_err(|error| error.to_string())?
            .len()
            > MAX_SCENARIO_TEXT_BYTES
        {
            return Err(format!(
                "tool {} fixture result is oversized",
                step.definition.name
            ));
        }
    }
    Ok(PreparedScenario {
        definitions,
        validators,
    })
}

fn validate_scenario_bounds(scenario: &ModelQualificationScenario) -> Result<(), String> {
    if scenario.name.is_empty() || scenario.name.len() > 128 {
        return Err("scenario name is empty or oversized".to_owned());
    }
    for (name, value) in [
        ("user prompt", scenario.user_prompt.as_str()),
        ("expected final text", scenario.expected_final_text.as_str()),
    ] {
        if value.is_empty() || value.len() > MAX_SCENARIO_TEXT_BYTES {
            return Err(format!("{name} is empty or oversized"));
        }
    }
    if scenario
        .system_prompt
        .as_ref()
        .is_some_and(|value| value.is_empty() || value.len() > MAX_SCENARIO_TEXT_BYTES)
    {
        return Err("system prompt is empty or oversized".to_owned());
    }
    if scenario.virtual_tool_steps.len() > MAX_SCENARIO_STEPS {
        return Err("too many virtual-tool steps".to_owned());
    }
    let limits = scenario.limits;
    if limits.max_model_turns == 0 || limits.max_model_turns > MAX_MODEL_TURNS {
        return Err("model-turn bound is zero or exceeds the hard limit".to_owned());
    }
    if usize::from(limits.max_tool_calls) < scenario.virtual_tool_steps.len()
        || usize::from(limits.max_tool_calls) > MAX_SCENARIO_STEPS
    {
        return Err(
            "tool-call bound cannot cover the scenario or exceeds the hard limit".to_owned(),
        );
    }
    if limits.max_output_tokens_per_turn == 0
        || limits.max_output_tokens_per_turn > MAX_OUTPUT_TOKENS
    {
        return Err("output-token bound is zero or exceeds the hard limit".to_owned());
    }
    if limits.context_budget_tokens == 0 || limits.context_budget_tokens > MAX_CONTEXT_TOKENS {
        return Err("context-token bound is zero or exceeds the hard limit".to_owned());
    }
    Ok(())
}

fn validate_tool_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || name.bytes().any(|byte| {
            !(byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'_' | b'.' | b'-'))
        })
    {
        return Err(format!("tool name is not canonical: {name}"));
    }
    Ok(())
}

fn assistant_text(message: &ModelMessage) -> Option<String> {
    let mut text = String::new();
    for part in &message.content {
        let ContentPart::Text(value) = part else {
            return None;
        };
        text.push_str(value);
    }
    Some(text)
}

fn bounded_detail(value: &str) -> String {
    const LIMIT: usize = 1_024;
    if value.len() <= LIMIT {
        return value.to_owned();
    }
    let mut end = LIMIT;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

#[cfg(test)]
mod tests {
    use super::{
        ModelQualificationFailure, ModelQualificationLimits, ModelQualificationScenario,
        VirtualToolStep, qualify_model_with_virtual_tools,
    };
    use local_ai_core::{
        ContentPart, EgressPolicy, FinishReason, InferenceMode, Locality, MessageId, ModelAdapter,
        ModelIdentity, ModelMessage, ModelRequest, ModelResponse, ModelRole, Sha256Digest,
        TokenUsage, ToolCallProposal, ToolDefinition,
    };
    use serde_json::json;
    use std::collections::VecDeque;
    use std::io;

    enum ScriptedTurn {
        Tool {
            call_id: MessageId,
            name: &'static str,
            arguments: serde_json::Value,
            reasoning: Option<&'static str>,
        },
        Parallel,
        Final(&'static str),
        Finish(FinishReason),
        Fail,
    }

    struct ScriptedAdapter {
        identity: ModelIdentity,
        turns: VecDeque<ScriptedTurn>,
        requests: Vec<ModelRequest>,
    }

    impl ScriptedAdapter {
        fn new(turns: impl IntoIterator<Item = ScriptedTurn>) -> Self {
            Self {
                identity: ModelIdentity {
                    model: "fixture/universal".to_owned(),
                    model_revision: "1".to_owned(),
                    artifact_sha256: Sha256Digest::hash(b"fixture"),
                    quantization: "fixture".to_owned(),
                    runtime: "scripted".to_owned(),
                    runtime_revision: "1".to_owned(),
                    hardware_profile: "test".to_owned(),
                    inference_mode: InferenceMode::Resident,
                    locality: Locality::SameProcess,
                    egress_policy: EgressPolicy::Offline,
                    multimodal_enabled: false,
                },
                turns: turns.into_iter().collect(),
                requests: Vec::new(),
            }
        }
    }

    impl ModelAdapter for ScriptedAdapter {
        type Error = io::Error;

        fn identity(&self) -> &ModelIdentity {
            &self.identity
        }

        fn infer(
            &mut self,
            request: &ModelRequest,
            _cancelled: &mut dyn FnMut() -> bool,
        ) -> Result<ModelResponse, Self::Error> {
            self.requests.push(request.clone());
            let turn = self
                .turns
                .pop_front()
                .ok_or_else(|| io::Error::other("script exhausted"))?;
            if matches!(turn, ScriptedTurn::Fail) {
                return Err(io::Error::other("scripted adapter failure"));
            }
            let (message, finish_reason) = match turn {
                ScriptedTurn::Tool {
                    call_id,
                    name,
                    arguments,
                    reasoning,
                } => (
                    ModelMessage {
                        role: ModelRole::Assistant,
                        content: Vec::new(),
                        reasoning_content: reasoning.map(str::to_owned),
                        tool_calls: vec![ToolCallProposal {
                            call_id,
                            name: name.to_owned(),
                            arguments,
                        }],
                    },
                    FinishReason::ToolCalls,
                ),
                ScriptedTurn::Parallel => (
                    ModelMessage {
                        role: ModelRole::Assistant,
                        content: Vec::new(),
                        reasoning_content: None,
                        tool_calls: ["first", "second"]
                            .into_iter()
                            .map(|name| ToolCallProposal {
                                call_id: MessageId::new(),
                                name: name.to_owned(),
                                arguments: json!({"key": "alpha"}),
                            })
                            .collect(),
                    },
                    FinishReason::ToolCalls,
                ),
                ScriptedTurn::Final(text) => (
                    ModelMessage {
                        role: ModelRole::Assistant,
                        content: vec![ContentPart::Text(text.to_owned())],
                        reasoning_content: Some("final reasoning".to_owned()),
                        tool_calls: Vec::new(),
                    },
                    FinishReason::Stop,
                ),
                ScriptedTurn::Finish(reason) => (
                    ModelMessage {
                        role: ModelRole::Assistant,
                        content: Vec::new(),
                        reasoning_content: None,
                        tool_calls: Vec::new(),
                    },
                    reason,
                ),
                ScriptedTurn::Fail => unreachable!("handled before response construction"),
            };
            Ok(ModelResponse {
                request_id: request.request_id,
                model: self.identity.clone(),
                message,
                usage: TokenUsage {
                    input_tokens: 10,
                    output_tokens: 4,
                },
                finish_reason,
                incomplete_tool_calls: Vec::new(),
                retained_reasoning_sha256: None,
            })
        }
    }

    fn tool_step() -> VirtualToolStep {
        VirtualToolStep {
            definition: ToolDefinition {
                name: "fixture_lookup".to_owned(),
                description: "Read a sealed fixture value".to_owned(),
                input_schema: json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {"key": {"const": "alpha"}},
                    "required": ["key"],
                    "additionalProperties": false
                }),
            },
            expected_arguments: json!({"key": "alpha"}),
            result: json!({"value": 37}),
        }
    }

    fn scenario() -> ModelQualificationScenario {
        ModelQualificationScenario {
            name: "single-virtual-tool".to_owned(),
            system_prompt: Some("Use the declared tool and return only the number.".to_owned()),
            user_prompt: "What is the sealed value for alpha?".to_owned(),
            expected_final_text: "37".to_owned(),
            virtual_tool_steps: vec![tool_step()],
            reasoning_effort: local_ai_core::ReasoningEffort::Low,
            sampling: local_ai_core::SamplingParameters::greedy(),
            limits: ModelQualificationLimits::default(),
        }
    }

    #[test]
    fn successful_tool_continuation_preserves_reasoning_and_linkage() {
        let call_id = MessageId::new();
        let mut adapter = ScriptedAdapter::new([
            ScriptedTurn::Tool {
                call_id,
                name: "fixture_lookup",
                arguments: json!({"key": "alpha"}),
                reasoning: Some("I must retrieve the fixture."),
            },
            ScriptedTurn::Final("37"),
        ]);
        let report = qualify_model_with_virtual_tools(&mut adapter, &scenario(), &mut || false);
        assert!(report.passed());
        assert_eq!(report.model_turns, 2);
        assert_eq!(report.tool_calls, 1);
        assert_eq!(adapter.requests.len(), 2);
        assert_eq!(
            adapter.requests[1].messages[2].reasoning_content.as_deref(),
            Some("I must retrieve the fixture.")
        );
        assert_eq!(
            adapter.requests[1].messages[2].tool_calls[0].call_id,
            call_id
        );
        assert_eq!(
            adapter.requests[1].messages[3].content,
            vec![ContentPart::ToolResult {
                call_id,
                result: json!({"value": 37}),
            }]
        );
    }

    #[test]
    fn no_tool_scenario_passes_without_inventing_a_call() {
        let mut scenario = scenario();
        scenario.virtual_tool_steps.clear();
        scenario.expected_final_text = "ready".to_owned();
        scenario.limits.max_tool_calls = 0;
        let mut adapter = ScriptedAdapter::new([ScriptedTurn::Final("ready")]);
        let report = qualify_model_with_virtual_tools(&mut adapter, &scenario, &mut || false);
        assert!(report.passed());
        assert_eq!(report.tool_calls, 0);
    }

    #[test]
    fn unknown_tool_and_schema_invalid_arguments_fail_closed() {
        let mut unknown = ScriptedAdapter::new([ScriptedTurn::Tool {
            call_id: MessageId::new(),
            name: "not_declared",
            arguments: json!({"key": "alpha"}),
            reasoning: None,
        }]);
        let report = qualify_model_with_virtual_tools(&mut unknown, &scenario(), &mut || false);
        assert!(matches!(
            report.failure,
            Some(ModelQualificationFailure::UnknownTool { .. })
        ));

        let mut invalid = ScriptedAdapter::new([ScriptedTurn::Tool {
            call_id: MessageId::new(),
            name: "fixture_lookup",
            arguments: json!({"key": 7}),
            reasoning: None,
        }]);
        let report = qualify_model_with_virtual_tools(&mut invalid, &scenario(), &mut || false);
        assert!(matches!(
            report.failure,
            Some(ModelQualificationFailure::ToolArgumentsInvalid { .. })
        ));
    }

    #[test]
    fn duplicate_call_ids_and_parallel_calls_fail_closed() {
        let call_id = MessageId::new();
        let mut repeated = scenario();
        repeated.virtual_tool_steps.push(tool_step());
        let mut duplicate = ScriptedAdapter::new([
            ScriptedTurn::Tool {
                call_id,
                name: "fixture_lookup",
                arguments: json!({"key": "alpha"}),
                reasoning: None,
            },
            ScriptedTurn::Tool {
                call_id,
                name: "fixture_lookup",
                arguments: json!({"key": "alpha"}),
                reasoning: None,
            },
        ]);
        let report = qualify_model_with_virtual_tools(&mut duplicate, &repeated, &mut || false);
        assert!(matches!(
            report.failure,
            Some(ModelQualificationFailure::DuplicateToolCallId { .. })
        ));

        let mut parallel = ScriptedAdapter::new([ScriptedTurn::Parallel]);
        let report = qualify_model_with_virtual_tools(&mut parallel, &scenario(), &mut || false);
        assert_eq!(
            report.failure,
            Some(ModelQualificationFailure::ParallelToolCalls { count: 2 })
        );
    }

    #[test]
    fn incomplete_sequence_wrong_final_and_turn_limit_are_distinct() {
        let mut incomplete = ScriptedAdapter::new([ScriptedTurn::Final("37")]);
        let report = qualify_model_with_virtual_tools(&mut incomplete, &scenario(), &mut || false);
        assert!(matches!(
            report.failure,
            Some(ModelQualificationFailure::ToolSequenceIncomplete { remaining: 1 })
        ));

        let mut no_tool = scenario();
        no_tool.virtual_tool_steps.clear();
        no_tool.limits.max_tool_calls = 0;
        let mut wrong = ScriptedAdapter::new([ScriptedTurn::Final("38")]);
        let report = qualify_model_with_virtual_tools(&mut wrong, &no_tool, &mut || false);
        assert_eq!(
            report.failure,
            Some(ModelQualificationFailure::FinalTextMismatch)
        );

        let mut limited = scenario();
        limited.limits.max_model_turns = 1;
        let mut adapter = ScriptedAdapter::new([ScriptedTurn::Tool {
            call_id: MessageId::new(),
            name: "fixture_lookup",
            arguments: json!({"key": "alpha"}),
            reasoning: None,
        }]);
        let report = qualify_model_with_virtual_tools(&mut adapter, &limited, &mut || false);
        assert_eq!(
            report.failure,
            Some(ModelQualificationFailure::ModelTurnBudgetExceeded)
        );

        let mut extra = ScriptedAdapter::new([
            ScriptedTurn::Tool {
                call_id: MessageId::new(),
                name: "fixture_lookup",
                arguments: json!({"key": "alpha"}),
                reasoning: None,
            },
            ScriptedTurn::Tool {
                call_id: MessageId::new(),
                name: "fixture_lookup",
                arguments: json!({"key": "alpha"}),
                reasoning: None,
            },
        ]);
        let report = qualify_model_with_virtual_tools(&mut extra, &scenario(), &mut || false);
        assert!(matches!(
            report.failure,
            Some(ModelQualificationFailure::UnexpectedExtraToolCall { .. })
        ));
    }

    #[test]
    fn cancellation_limits_and_adapter_failure_are_not_retried() {
        let mut cancelled = ScriptedAdapter::new([ScriptedTurn::Final("37")]);
        let report = qualify_model_with_virtual_tools(&mut cancelled, &scenario(), &mut || true);
        assert_eq!(report.failure, Some(ModelQualificationFailure::Cancelled));
        assert!(cancelled.requests.is_empty());

        for reason in [FinishReason::OutputLimit, FinishReason::Cancelled] {
            let mut adapter = ScriptedAdapter::new([ScriptedTurn::Finish(reason)]);
            let report = qualify_model_with_virtual_tools(&mut adapter, &scenario(), &mut || false);
            assert!(matches!(
                report.failure,
                Some(ModelQualificationFailure::OutputLimit | ModelQualificationFailure::Cancelled)
            ));
        }

        let mut failed = ScriptedAdapter::new([ScriptedTurn::Fail, ScriptedTurn::Final("37")]);
        let report = qualify_model_with_virtual_tools(&mut failed, &scenario(), &mut || false);
        assert!(matches!(
            report.failure,
            Some(ModelQualificationFailure::Adapter { .. })
        ));
        assert_eq!(failed.requests.len(), 1);
        assert_eq!(failed.turns.len(), 1);
    }

    #[test]
    fn invalid_fixture_is_rejected_before_adapter_call() {
        let mut invalid = scenario();
        invalid.virtual_tool_steps[0].expected_arguments = json!({"key": 7});
        let mut adapter = ScriptedAdapter::new([ScriptedTurn::Final("37")]);
        let report = qualify_model_with_virtual_tools(&mut adapter, &invalid, &mut || false);
        assert!(matches!(
            report.failure,
            Some(ModelQualificationFailure::InvalidScenario { .. })
        ));
        assert!(adapter.requests.is_empty());

        let mut repeated = scenario();
        repeated.virtual_tool_steps.push(tool_step());
        repeated.virtual_tool_steps[1].expected_arguments = json!({"key": 7});
        let mut adapter = ScriptedAdapter::new([ScriptedTurn::Final("37")]);
        let report = qualify_model_with_virtual_tools(&mut adapter, &repeated, &mut || false);
        assert!(matches!(
            report.failure,
            Some(ModelQualificationFailure::InvalidScenario { .. })
        ));
        assert!(adapter.requests.is_empty());
    }

    #[test]
    #[ignore = "explicit 10,000-run provider-neutral virtual-tool stress"]
    fn ten_thousand_virtual_tool_runs_preserve_bounds_and_linkage() {
        let scenario = scenario();
        for _ in 0..10_000 {
            let mut adapter = ScriptedAdapter::new([
                ScriptedTurn::Tool {
                    call_id: MessageId::new(),
                    name: "fixture_lookup",
                    arguments: json!({"key": "alpha"}),
                    reasoning: Some("retrieve"),
                },
                ScriptedTurn::Final("37"),
            ]);
            let report = qualify_model_with_virtual_tools(&mut adapter, &scenario, &mut || false);
            assert!(report.passed());
            assert_eq!(report.model_turns, 2);
            assert_eq!(report.tool_calls, 1);
            assert_eq!(adapter.requests.len(), 2);
        }
    }
}
