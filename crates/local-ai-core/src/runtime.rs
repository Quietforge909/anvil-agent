use crate::{EgressPolicy, Locality, MessageId, SessionId, Sha256Digest};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InferenceMode {
    Resident,
    ExpertStreamed,
    HostOffload,
    MultiNode,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelIdentity {
    pub model: String,
    pub model_revision: String,
    pub artifact_sha256: Sha256Digest,
    pub quantization: String,
    pub runtime: String,
    pub runtime_revision: String,
    pub hardware_profile: String,
    pub inference_mode: InferenceMode,
    pub locality: Locality,
    pub egress_policy: EgressPolicy,
    pub multimodal_enabled: bool,
}

impl ModelIdentity {
    /// Whether this identity may use resident exact-token preflight instead of
    /// hosted request/cost admission.
    ///
    /// Same-host residents remain offline. A remote resident is admitted only
    /// for the owner's current authorized session; host-offload, multi-node,
    /// and persistent remote identities must use their separate admission
    /// paths.
    #[must_use]
    pub const fn permits_resident_exact_preflight(&self) -> bool {
        matches!(
            (self.inference_mode, self.locality, self.egress_policy),
            (
                InferenceMode::Resident,
                Locality::SameProcess | Locality::SameMachine,
                EgressPolicy::Offline,
            ) | (
                InferenceMode::Resident,
                Locality::Remote,
                EgressPolicy::OwnerAuthorizedSession,
            )
        )
    }

    /// Validate the declared model, runtime, hardware, and locality identity.
    ///
    /// # Errors
    ///
    /// Returns [`ModelIdentityError`] for empty or oversized identity fields,
    /// or for a contradictory remote-and-offline declaration.
    pub fn validate(&self) -> Result<(), ModelIdentityError> {
        for (name, value) in [
            ("model", &self.model),
            ("model_revision", &self.model_revision),
            ("quantization", &self.quantization),
            ("runtime", &self.runtime),
            ("runtime_revision", &self.runtime_revision),
            ("hardware_profile", &self.hardware_profile),
        ] {
            if value.trim().is_empty() || value.len() > 512 {
                return Err(ModelIdentityError::InvalidField { name });
            }
        }
        if self.egress_policy == EgressPolicy::Offline && self.locality == Locality::Remote {
            return Err(ModelIdentityError::OfflineRemoteContradiction);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ModelIdentityError {
    #[error("model identity field is empty or oversized: {name}")]
    InvalidField { name: &'static str },
    #[error("a remote adapter cannot declare an offline egress policy")]
    OfflineRemoteContradiction,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelRole {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    #[default]
    Low,
    High,
    Max,
}

/// Controller-visible purpose of one model generation nested inside a durable
/// parent action. This value is evidence and routing context, never authority.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelInvocationKind {
    ResearchPlan,
    ResearchRefine,
    ResearchCoveragePlan,
    ResearchCoverageAssess,
    ResearchScout,
    ResearchSynthesize,
    ResearchAssess,
    ResearchGroup,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SamplingParameters {
    /// Sampling temperature in thousandths (`1000` = `1.000`).
    #[schemars(range(min = 0, max = 2_000))]
    pub temperature_milli: u16,
    /// Nucleus probability in thousandths (`950` = `0.950`).
    #[schemars(range(min = 1, max = 1_000))]
    pub top_p_milli: u16,
}

impl SamplingParameters {
    pub const SCALE: u16 = 1_000;
    pub const MAX_TEMPERATURE_MILLI: u16 = 2_000;

    #[must_use]
    pub const fn greedy() -> Self {
        Self {
            temperature_milli: 0,
            top_p_milli: Self::SCALE,
        }
    }

    /// Validate exact fixed-point generation controls.
    ///
    /// # Errors
    ///
    /// Returns [`SamplingParametersError`] when temperature exceeds 2.000 or
    /// top-p is outside 0.001 through 1.000.
    pub const fn validate(self) -> Result<(), SamplingParametersError> {
        if self.temperature_milli > Self::MAX_TEMPERATURE_MILLI {
            return Err(SamplingParametersError::TemperatureOutOfRange);
        }
        if self.top_p_milli == 0 || self.top_p_milli > Self::SCALE {
            return Err(SamplingParametersError::TopPOutOfRange);
        }
        Ok(())
    }
}

impl Default for SamplingParameters {
    fn default() -> Self {
        Self::greedy()
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SamplingParametersError {
    #[error("sampling temperature must be between 0.000 and 2.000")]
    TemperatureOutOfRange,
    #[error("sampling top-p must be between 0.001 and 1.000")]
    TopPOutOfRange,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "data")]
pub enum ContentPart {
    Text(String),
    Image {
        evidence_sha256: Sha256Digest,
        media_type: String,
    },
    Video {
        evidence_sha256: Sha256Digest,
        media_type: String,
    },
    ToolResult {
        call_id: MessageId,
        result: Value,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelMessage {
    pub role: ModelRole,
    pub content: Vec<ContentPart>,
    /// Model reasoning retained for immediate continuation. Durable storage may
    /// additionally retain the same bytes by evidence digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
    /// Structured assistant tool calls needed to reconstruct later turns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCallProposal>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Controller-derived restriction for one model generation turn.
///
/// Declared tool definitions remain the authoritative executable contracts.
/// This narrower value only tells an adapter that settled controller evidence
/// admits exactly one next proposal. The controller must still validate the
/// returned proposal before execution.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallConstraint {
    pub name: String,
    pub arguments: Value,
}

/// Controller-declared grammar assistance for one structured text response.
///
/// This narrows provider generation only. It does not validate the returned
/// value, grant tool authority, or let model output certify an operation.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelOutputConstraint {
    #[schemars(schema_with = "json_object_schema")]
    pub json_schema: Value,
}

fn json_object_schema(_generator: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "object"})
}

impl ToolCallConstraint {
    /// Derive the provider-facing JSON Schema that permits only these exact
    /// arguments while retaining explicit object property names and values.
    #[must_use]
    pub fn exact_input_schema(&self) -> Value {
        let Some(arguments) = self.arguments.as_object() else {
            return json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "const": self.arguments,
            });
        };
        let properties = arguments
            .iter()
            .map(|(name, value)| (name.clone(), json!({"const": value})))
            .collect::<Map<_, _>>();
        let required = arguments.keys().cloned().collect::<Vec<_>>();
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequest {
    pub request_id: MessageId,
    pub session_id: SessionId,
    pub messages: Vec<ModelMessage>,
    pub tools: Vec<ToolDefinition>,
    /// Tool names present only in controller-retained assistant history.
    ///
    /// These names make historical call/result pairs renderable after a
    /// bounded dynamic catalog evicts their schemas. They are not available
    /// for the next generation and confer no validation or execution
    /// authority.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 128))]
    pub historical_tool_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_constraint: Option<ToolCallConstraint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_constraint: Option<ModelOutputConstraint>,
    #[serde(default)]
    pub reasoning_effort: ReasoningEffort,
    /// Optional provider-neutral upper bound for tokens emitted inside one
    /// model-native reasoning block. `None` requests no explicit bound; `0`
    /// requests an immediate transition out of reasoning when the qualified
    /// adapter/runtime supports that transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = 2_147_483_647))]
    pub max_reasoning_tokens: Option<u32>,
    #[serde(default)]
    pub sampling: SamplingParameters,
    /// Reserved generation capacity for a same-context summary after work settles.
    /// Included in `max_output_tokens`, but unavailable to ordinary generation.
    /// Zero preserves the exact historical request serialization and behavior.
    #[serde(default, skip_serializing_if = "summary_reserve_disabled")]
    pub summary_reserve_tokens: u32,
    pub max_output_tokens: u32,
    pub context_budget_tokens: u32,
}

/// Provider-neutral model input before the owning controller binds its durable
/// request identity.
///
/// Keeping identity allocation outside model-specific orchestration lets a
/// restarted controller reproduce and reconcile nested generations without a
/// fresh random request ID changing the admitted input.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequestDraft {
    pub session_id: SessionId,
    pub messages: Vec<ModelMessage>,
    pub tools: Vec<ToolDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 128))]
    pub historical_tool_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_constraint: Option<ToolCallConstraint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_constraint: Option<ModelOutputConstraint>,
    #[serde(default)]
    pub reasoning_effort: ReasoningEffort,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = 2_147_483_647))]
    pub max_reasoning_tokens: Option<u32>,
    #[serde(default)]
    pub sampling: SamplingParameters,
    #[serde(default, skip_serializing_if = "summary_reserve_disabled")]
    pub summary_reserve_tokens: u32,
    pub max_output_tokens: u32,
    pub context_budget_tokens: u32,
}

fn summary_reserve_disabled(value: &u32) -> bool {
    *value == 0
}

impl ModelRequestDraft {
    /// Replace only the retained message context and derive the rendering-only
    /// historical tool names that are still present in that exact context.
    /// Active tool definitions and every generation control remain unchanged.
    #[must_use]
    pub fn with_retained_messages(&self, messages: &[ModelMessage]) -> Self {
        let mut request = self.clone();
        request.messages = messages.to_vec();
        request.historical_tool_names =
            retained_model_tool_names(&self.historical_tool_names, &self.tools, messages);
        request
    }

    /// Bind one controller-selected request identity without changing payload.
    #[must_use]
    pub fn bind(self, request_id: MessageId) -> ModelRequest {
        ModelRequest {
            request_id,
            session_id: self.session_id,
            messages: self.messages,
            tools: self.tools,
            historical_tool_names: self.historical_tool_names,
            tool_call_constraint: self.tool_call_constraint,
            output_constraint: self.output_constraint,
            reasoning_effort: self.reasoning_effort,
            max_reasoning_tokens: self.max_reasoning_tokens,
            sampling: self.sampling,
            summary_reserve_tokens: self.summary_reserve_tokens,
            max_output_tokens: self.max_output_tokens,
            context_budget_tokens: self.context_budget_tokens,
        }
    }
}

/// Derive names required only to render settled calls in an exact retained
/// message context. The names do not make a tool executable.
#[must_use]
pub fn retained_model_tool_names(
    existing: &[String],
    tools: &[ToolDefinition],
    messages: &[ModelMessage],
) -> Vec<String> {
    let calls = messages
        .iter()
        .filter(|message| message.role == ModelRole::Assistant)
        .flat_map(|message| &message.tool_calls);
    let present = calls
        .clone()
        .map(|call| call.name.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let mut names = existing
        .iter()
        .filter(|name| present.contains(name.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    for call in calls {
        if !tools.iter().any(|tool| tool.name == call.name) && !names.contains(&call.name) {
            names.push(call.name.clone());
        }
    }
    names
}

impl From<&ModelRequest> for ModelRequestDraft {
    fn from(request: &ModelRequest) -> Self {
        Self {
            session_id: request.session_id,
            messages: request.messages.clone(),
            tools: request.tools.clone(),
            historical_tool_names: request.historical_tool_names.clone(),
            tool_call_constraint: request.tool_call_constraint.clone(),
            output_constraint: request.output_constraint.clone(),
            reasoning_effort: request.reasoning_effort,
            max_reasoning_tokens: request.max_reasoning_tokens,
            sampling: request.sampling,
            summary_reserve_tokens: request.summary_reserve_tokens,
            max_output_tokens: request.max_output_tokens,
            context_budget_tokens: request.context_budget_tokens,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallProposal {
    pub call_id: MessageId,
    pub name: String,
    pub arguments: Value,
}

/// One provider-native tool call whose argument stream ended before it became
/// valid JSON because the admitted model response reached its output limit.
///
/// This is transient, untrusted model output. It grants no capability and is
/// actionable only through a controller-owned, tool-specific recovery policy.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IncompleteToolCall {
    pub call_id: MessageId,
    pub name: String,
    pub arguments_sha256: Sha256Digest,
    pub arguments_bytes: u64,
    /// Transient malformed bytes. Durable/report serialization deliberately
    /// omits them; the hash and length above remain auditable.
    #[serde(skip, default)]
    #[schemars(skip)]
    pub arguments: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    ToolCalls,
    OutputLimit,
    Cancelled,
    RuntimeError,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelResponse {
    pub request_id: MessageId,
    pub model: ModelIdentity,
    pub message: ModelMessage,
    pub usage: TokenUsage,
    pub finish_reason: FinishReason,
    /// Provider-native calls that reached the output limit before their
    /// arguments became valid JSON. They are never ordinary tool proposals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 1))]
    pub incomplete_tool_calls: Vec<IncompleteToolCall>,
    pub retained_reasoning_sha256: Option<Sha256Digest>,
}

/// Exact provider-side token count for one fully rendered request.
///
/// Returning this evidence is optional because not every runtime exposes a
/// side-effect-free counting endpoint. When present, the adapter guarantees
/// that the same template, tools, constraints, and messages used for
/// inference were counted.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequestPreflight {
    pub input_tokens: u64,
    pub counter_identity: String,
}

/// Provider-neutral durable admission for a hosted request whose exact native
/// input-token count is available only after the remote provider responds.
///
/// This is deliberately not a [`ModelRequestPreflight`]. The controller binds
/// the exact rendered request and reserves the maximum authorized request cost
/// before egress instead of presenting a local token estimate as exact.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostedModelRequestAdmission {
    pub provider: String,
    pub upstream_provider: String,
    pub provider_model: String,
    pub routing_profile_sha256: Sha256Digest,
    pub provider_request_sha256: Sha256Digest,
    pub request_budget_nano_usd: u64,
    pub campaign_budget_nano_usd: u64,
}

/// Provider-returned usage and billing evidence for one admitted hosted
/// request. The surrounding evidence object is content addressed separately.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostedModelUsageEvidence {
    pub provider: String,
    pub upstream_provider: String,
    pub requested_model: String,
    pub returned_model: String,
    pub generation_id: String,
    pub routing_profile_sha256: Sha256Digest,
    pub provider_request_sha256: Sha256Digest,
    pub provider_response_sha256: Sha256Digest,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub reasoning_tokens: u64,
    pub cached_input_tokens: u64,
    pub cost_nano_usd: u64,
    pub upstream_cost_nano_usd: Option<u64>,
    pub byok: Option<bool>,
}

/// Provider-neutral synchronous model adapter boundary.
pub trait ModelAdapter {
    type Error: std::error::Error + Send + Sync + 'static;

    fn identity(&self) -> &ModelIdentity;

    /// Count the exact rendered request before generation when the runtime
    /// supports a side-effect-free provider-native counter.
    ///
    /// The default advertises that exact preflight is unavailable. Callers
    /// must not substitute an estimate and label it exact.
    ///
    /// # Errors
    ///
    /// Returns the adapter error when an advertised exact preflight cannot be
    /// completed. The caller should fail closed rather than infer anyway.
    fn preflight(
        &mut self,
        _request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        Ok(None)
    }

    /// Produce one model response for the typed request.
    ///
    /// `cancelled` is polled while inference is active. Implementations must
    /// not silently retry an interrupted request.
    ///
    /// # Errors
    ///
    /// Returns the adapter's error when inference cannot complete or its output
    /// cannot satisfy the adapter contract.
    fn infer(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error>;

    /// Count a summary continuation without dropping the active tool definitions
    /// or changing the retained work-message prefix. No tool is executable in
    /// this generation. Adapters must qualify this route before using it live.
    fn preflight_context_summary(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        self.preflight(request, cancelled)
    }

    /// Generate the dedicated summary continuation of the active working turn.
    /// It is not an ordinary work/action response and must never execute tools.
    fn infer_context_summary(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.infer(request, cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ContentPart, InferenceMode, ModelIdentity, ModelIdentityError, ModelMessage, ModelRequest,
        ModelRequestDraft, ModelRole, ReasoningEffort, SamplingParameters, SamplingParametersError,
        ToolCallConstraint, ToolCallProposal,
    };
    use crate::{
        EgressPolicy, Locality, MessageId, SessionId, Sha256Digest, ToolSchemaLimits,
        ToolSchemaValidator,
    };

    fn identity() -> ModelIdentity {
        ModelIdentity {
            model: "fixture/model".to_owned(),
            model_revision: "revision".to_owned(),
            artifact_sha256: Sha256Digest::hash(b"artifact"),
            quantization: "fixture".to_owned(),
            runtime: "fixture-runtime".to_owned(),
            runtime_revision: "1".to_owned(),
            hardware_profile: "test-host".to_owned(),
            inference_mode: InferenceMode::ExpertStreamed,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        }
    }

    #[test]
    fn resident_exact_preflight_admission_is_transport_specific() {
        let mut identity = identity();
        identity.inference_mode = InferenceMode::Resident;
        assert!(identity.permits_resident_exact_preflight());

        identity.locality = Locality::Remote;
        identity.egress_policy = EgressPolicy::OwnerAuthorizedSession;
        assert!(identity.permits_resident_exact_preflight());

        identity.inference_mode = InferenceMode::HostOffload;
        assert!(!identity.permits_resident_exact_preflight());
        identity.inference_mode = InferenceMode::Resident;
        identity.egress_policy = EgressPolicy::OwnerAuthorizedPersistent;
        assert!(!identity.permits_resident_exact_preflight());
    }

    #[test]
    fn streamed_identity_remains_explicit_and_valid() {
        let identity = identity();
        assert_eq!(identity.inference_mode, InferenceMode::ExpertStreamed);
        assert!(identity.validate().is_ok());
    }

    #[test]
    fn remote_cannot_be_mislabeled_offline() {
        let mut identity = identity();
        identity.locality = Locality::Remote;
        assert_eq!(
            identity.validate(),
            Err(ModelIdentityError::OfflineRemoteContradiction)
        );
    }

    #[test]
    fn assistant_history_preserves_reasoning_and_tool_calls() {
        let message = ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text("I will inspect it.".to_owned())],
            reasoning_content: Some("The repository needs inspection first.".to_owned()),
            tool_calls: vec![ToolCallProposal {
                call_id: MessageId::new(),
                name: "file_read".to_owned(),
                arguments: serde_json::json!({"path": "src/lib.rs"}),
            }],
        };
        let encoded = serde_json::to_value(&message).expect("serialize model message");
        assert_eq!(
            encoded["reasoning_content"],
            "The repository needs inspection first."
        );
        assert_eq!(encoded["tool_calls"][0]["name"], "file_read");
        let decoded: ModelMessage =
            serde_json::from_value(encoded).expect("deserialize model message");
        assert_eq!(decoded, message);
    }

    #[test]
    fn prior_message_shape_defaults_new_history_fields() {
        let message: ModelMessage = serde_json::from_value(serde_json::json!({
            "role": "user",
            "content": [{"type": "text", "data": "hello"}]
        }))
        .expect("prior message remains readable");
        assert!(message.reasoning_content.is_none());
        assert!(message.tool_calls.is_empty());
    }

    #[test]
    fn prior_request_shape_defaults_generation_controls() {
        let request = ModelRequest {
            request_id: MessageId::new(),
            session_id: SessionId::new(),
            messages: vec![ModelMessage {
                role: ModelRole::User,
                content: vec![ContentPart::Text("hello".to_owned())],
                reasoning_content: None,
                tool_calls: Vec::new(),
            }],
            tools: Vec::new(),
            historical_tool_names: Vec::new(),
            tool_call_constraint: None,
            output_constraint: None,
            reasoning_effort: ReasoningEffort::Max,
            max_reasoning_tokens: Some(256),
            sampling: SamplingParameters {
                temperature_milli: 1_000,
                top_p_milli: 950,
            },
            summary_reserve_tokens: 0,
            max_output_tokens: 64,
            context_budget_tokens: 4_096,
        };
        let mut encoded = serde_json::to_value(&request).expect("serialize model request");
        let object = encoded.as_object_mut().expect("request object");
        object.remove("reasoning_effort");
        object.remove("max_reasoning_tokens");
        object.remove("sampling");
        let decoded: ModelRequest =
            serde_json::from_value(encoded).expect("prior request remains readable");
        assert_eq!(decoded.reasoning_effort, ReasoningEffort::Low);
        assert_eq!(decoded.max_reasoning_tokens, None);
        assert_eq!(decoded.sampling, SamplingParameters::greedy());
        assert!(decoded.historical_tool_names.is_empty());
        assert!(decoded.tool_call_constraint.is_none());
        assert!(decoded.output_constraint.is_none());
    }

    #[test]
    fn controller_request_binding_changes_only_the_request_identity() {
        let original = ModelRequest {
            request_id: MessageId::new(),
            session_id: SessionId::new(),
            messages: vec![ModelMessage {
                role: ModelRole::User,
                content: vec![ContentPart::Text("bounded child request".to_owned())],
                reasoning_content: None,
                tool_calls: Vec::new(),
            }],
            tools: Vec::new(),
            historical_tool_names: vec!["prior.tool".to_owned()],
            tool_call_constraint: None,
            output_constraint: None,
            reasoning_effort: ReasoningEffort::High,
            max_reasoning_tokens: Some(128),
            sampling: SamplingParameters::greedy(),
            summary_reserve_tokens: 0,
            max_output_tokens: 256,
            context_budget_tokens: 8_192,
        };
        let draft = ModelRequestDraft::from(&original);
        let replacement_id = MessageId::new();
        let rebound = draft.clone().bind(replacement_id);
        assert_eq!(rebound.request_id, replacement_id);
        assert_eq!(ModelRequestDraft::from(&rebound), draft);
        assert_ne!(rebound.request_id, original.request_id);
    }

    #[test]
    fn exact_tool_constraint_schema_preserves_json_null_and_rejects_differences() {
        let constraint = ToolCallConstraint {
            name: "process.run".to_owned(),
            arguments: serde_json::json!({
                "arguments": ["-c", "expected.sha256"],
                "environment": {},
                "program": "sha256sum",
                "timeout_ms": 5000,
                "working_directory": null
            }),
        };
        let schema = constraint.exact_input_schema();
        assert_eq!(
            schema["properties"]["working_directory"]["const"],
            serde_json::Value::Null
        );
        let validator = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default())
            .expect("exact schema compiles");
        assert!(validator.validate(&constraint.arguments).is_ok());
        let mut wrong = constraint.arguments.clone();
        wrong["working_directory"] = serde_json::json!("null");
        assert!(validator.validate(&wrong).is_err());
        let mut extra = constraint.arguments;
        extra["invented"] = serde_json::json!(true);
        assert!(validator.validate(&extra).is_err());
    }

    #[test]
    fn fixed_point_sampling_bounds_are_exact() {
        for valid in [
            SamplingParameters::greedy(),
            SamplingParameters {
                temperature_milli: 1_000,
                top_p_milli: 950,
            },
            SamplingParameters {
                temperature_milli: 2_000,
                top_p_milli: 1,
            },
        ] {
            assert_eq!(valid.validate(), Ok(()));
        }
        assert_eq!(
            SamplingParameters {
                temperature_milli: 2_001,
                top_p_milli: 1_000,
            }
            .validate(),
            Err(SamplingParametersError::TemperatureOutOfRange)
        );
        assert_eq!(
            SamplingParameters {
                temperature_milli: 1_000,
                top_p_milli: 0,
            }
            .validate(),
            Err(SamplingParametersError::TopPOutOfRange)
        );
    }

    #[test]
    fn sampling_schema_matches_semantic_bounds() {
        let schema = serde_json::to_value(schemars::schema_for!(SamplingParameters))
            .expect("serialize sampling schema");
        assert_eq!(schema["properties"]["temperature_milli"]["minimum"], 0);
        assert_eq!(schema["properties"]["temperature_milli"]["maximum"], 2_000);
        assert_eq!(schema["properties"]["top_p_milli"]["minimum"], 1);
        assert_eq!(schema["properties"]["top_p_milli"]["maximum"], 1_000);
    }
}
