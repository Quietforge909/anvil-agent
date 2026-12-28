use crate::{ToolSchemaError, ToolSchemaLimits, ToolSchemaValidator};
use local_ai_core::{
    ContentPart, CredentialHandleId, EgressPolicy, FinishReason, HostedModelRequestAdmission,
    HostedModelUsageEvidence, IncompleteToolCall, InferenceMode, Locality, MessageId, ModelAdapter,
    ModelIdentity, ModelIdentityError, ModelMessage, ModelRequest, ModelResponse, ModelRole,
    ReasoningEffort, SamplingParametersError, SessionId, Sha256Digest, TokenUsage,
    ToolCallProposal,
};
use local_ai_vault::{CredentialVault, SecretValue, VaultError};
use serde::Deserialize;
use serde_json::{Map, Number, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::str;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use ureq::config::Config;
use zeroize::Zeroizing;

pub const OPENROUTER_API_URL: &str = "https://openrouter.ai/api/v1/chat/completions";
pub const OPENROUTER_PROVIDER: &str = "openrouter.ai";
pub const OPENROUTER_ADAPTER: &str = "openrouter.chat-completions";
pub const OPENROUTER_OPERATION: &str = "model.infer";
pub const OPENROUTER_CREDENTIAL_FIELD: &str = "api_key";

const MAX_ID_BYTES: usize = 512;
const MAX_MODEL_FIELD_BYTES: usize = 512;
const MAX_TOOL_DESCRIPTION_BYTES: usize = 16 * 1024;
const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;
const REMOTE_WEIGHT_ARTIFACT_UNKNOWN: &[u8] =
    b"local-ai:model-artifact:v1:remote-provider-weight-artifact-unknown";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenRouterPrivacyMode {
    StrictZdr,
    PublicSyntheticNonZdr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenRouterContentScope {
    OwnerAuthorizedPrivate,
    PublicSynthetic,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenRouterReasoningProfile {
    pub low: Option<String>,
    pub high: Option<String>,
    pub max: Option<String>,
    /// One controller effort that deliberately uses the catalog-declared
    /// provider default by omitting the request `reasoning` parameter.
    pub provider_default: Option<ReasoningEffort>,
    pub supports_token_budget: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenRouterCatalogReasoning {
    /// `None` means the catalog omitted effort selection. An advertised list
    /// is always nonempty and contains the exact accepted gateway values.
    pub supported_efforts: Option<BTreeSet<String>>,
    pub supports_token_budget: bool,
    pub mandatory: bool,
    pub default_enabled: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenRouterCatalogAttestation {
    pub captured_at_ms: i64,
    pub model_catalog_sha256: Sha256Digest,
    pub endpoint_catalog_sha256: Sha256Digest,
    pub zdr_catalog_sha256: Sha256Digest,
    pub model_id: String,
    pub canonical_model: String,
    pub upstream_provider: String,
    pub endpoint_name: String,
    pub provider_tag: String,
    pub context_length: u32,
    pub max_completion_tokens: u32,
    pub quantization: String,
    pub prompt_nano_usd_per_token: u64,
    pub completion_nano_usd_per_token: u64,
    pub supported_parameters: BTreeSet<String>,
    pub reasoning: OpenRouterCatalogReasoning,
    pub tool_choice_modes: BTreeSet<String>,
    pub zdr: bool,
    pub status: i32,
}

impl OpenRouterCatalogAttestation {
    fn validate(&self) -> Result<(), OpenRouterAdapterError> {
        for (name, value) in [
            ("catalog model id", self.model_id.as_str()),
            ("catalog canonical model", self.canonical_model.as_str()),
            ("catalog upstream provider", self.upstream_provider.as_str()),
            ("catalog endpoint name", self.endpoint_name.as_str()),
            ("catalog provider tag", self.provider_tag.as_str()),
            ("catalog quantization", self.quantization.as_str()),
        ] {
            validate_wire_field(name, value)?;
        }
        if self.captured_at_ms < 0
            || self.context_length == 0
            || self.max_completion_tokens == 0
            || self.max_completion_tokens > self.context_length
            || self.status != 0
            || !self.supported_parameters.contains("max_tokens")
            || !self.supported_parameters.contains("temperature")
            || !self.supported_parameters.contains("top_p")
            || !self.supported_parameters.contains("reasoning")
            || self.reasoning.mandatory && !self.reasoning.default_enabled
            || self
                .reasoning
                .supported_efforts
                .as_ref()
                .is_some_and(BTreeSet::is_empty)
        {
            return Err(OpenRouterAdapterError::InvalidCatalogAttestation);
        }
        Ok(())
    }
}

impl OpenRouterReasoningProfile {
    fn provider_effort(&self, effort: ReasoningEffort) -> Option<&str> {
        match effort {
            ReasoningEffort::Low => self.low.as_deref(),
            ReasoningEffort::High => self.high.as_deref(),
            ReasoningEffort::Max => self.max.as_deref(),
        }
    }

    fn validate(&self) -> Result<(), OpenRouterAdapterError> {
        for value in [&self.low, &self.high, &self.max].into_iter().flatten() {
            if !matches!(
                value.as_str(),
                "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
            ) {
                return Err(OpenRouterAdapterError::InvalidProfile(
                    "reasoning mapping contains an unsupported provider effort",
                ));
            }
        }
        if self.low.is_none()
            && self.high.is_none()
            && self.max.is_none()
            && self.provider_default.is_none()
        {
            return Err(OpenRouterAdapterError::InvalidProfile(
                "at least one reasoning effort or provider default must be mapped",
            ));
        }
        if self
            .provider_default
            .is_some_and(|effort| self.provider_effort(effort).is_some())
        {
            return Err(OpenRouterAdapterError::InvalidProfile(
                "provider-default reasoning cannot also have an explicit effort mapping",
            ));
        }
        Ok(())
    }

    fn uses_provider_default(&self, effort: ReasoningEffort) -> bool {
        self.provider_default == Some(effort)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenRouterTransportLimits {
    pub max_request_bytes: usize,
    pub max_response_bytes: u64,
    pub max_header_bytes: usize,
    pub total_timeout: Duration,
    pub connect_timeout: Duration,
    pub response_timeout: Duration,
    pub body_timeout: Duration,
}

impl OpenRouterTransportLimits {
    fn validate(self) -> Result<(), OpenRouterAdapterError> {
        if self.max_request_bytes == 0
            || self.max_response_bytes == 0
            || self.max_header_bytes == 0
            || self.total_timeout.is_zero()
            || self.connect_timeout.is_zero()
            || self.response_timeout.is_zero()
            || self.body_timeout.is_zero()
            || self.connect_timeout > self.total_timeout
            || self.response_timeout > self.total_timeout
            || self.body_timeout > self.total_timeout
        {
            return Err(OpenRouterAdapterError::InvalidProfile(
                "transport limits must be finite, nonzero, and internally bounded",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenRouterProfile {
    pub identity: ModelIdentity,
    pub authorized_session_id: SessionId,
    pub content_scope: OpenRouterContentScope,
    pub privacy_mode: OpenRouterPrivacyMode,
    pub model_id: String,
    pub accepted_response_models: BTreeSet<String>,
    pub upstream_provider: String,
    pub catalog: OpenRouterCatalogAttestation,
    pub catalog_max_age: Duration,
    pub context_size: u32,
    pub reasoning: OpenRouterReasoningProfile,
    pub tools_enabled: bool,
    pub structured_output_enabled: bool,
    /// Maximum number of tool definitions that may be offered on one turn.
    pub max_tools: usize,
    /// Maximum number of tool calls that one assistant message may return.
    pub max_tool_calls: usize,
    pub max_output_bytes: usize,
    pub max_reasoning_bytes: usize,
    pub tool_schema_limits: ToolSchemaLimits,
    pub transport_limits: OpenRouterTransportLimits,
    /// Exact provider-routing ceiling in nano-USD per token. `OpenRouter` receives
    /// the equivalent USD-per-million-token value.
    pub max_prompt_nano_usd_per_token: u64,
    pub max_completion_nano_usd_per_token: u64,
    pub max_request_nano_usd: u64,
    pub max_campaign_nano_usd: u64,
    /// Non-ZDR profiles can send only controller-preauthorized exact request
    /// bodies. Strict ZDR profiles must leave this empty.
    pub authorized_public_request_sha256: BTreeSet<Sha256Digest>,
}

impl OpenRouterProfile {
    /// Validate one immutable hosted-model routing and egress profile.
    pub fn validate(&self) -> Result<(), OpenRouterAdapterError> {
        self.validate_inner(true)
    }

    fn validate_inner(
        &self,
        require_public_authorization: bool,
    ) -> Result<(), OpenRouterAdapterError> {
        self.validate_identity_and_limits()?;
        self.validate_catalog_compatibility()?;
        self.validate_privacy(require_public_authorization)
    }

    fn validate_identity_and_limits(&self) -> Result<(), OpenRouterAdapterError> {
        self.identity.validate()?;
        self.transport_limits.validate()?;
        if self.identity.locality != Locality::Remote
            || self.identity.egress_policy == EgressPolicy::Offline
            || self.identity.inference_mode != InferenceMode::HostOffload
            || self.identity.multimodal_enabled
            || self.identity.model != self.model_id
            || self.identity.runtime != "openrouter"
            || self.identity.model_revision != self.catalog.canonical_model
            || self.identity.artifact_sha256 != remote_weight_artifact_unknown_sha256()
        {
            return Err(OpenRouterAdapterError::UnsafeIdentity);
        }
        validate_wire_field("model id", &self.model_id)?;
        validate_wire_field("upstream provider", &self.upstream_provider)?;
        self.catalog.validate()?;
        if self.accepted_response_models.is_empty()
            || self
                .accepted_response_models
                .iter()
                .any(|model| validate_wire_field("accepted response model", model).is_err())
            || self.context_size == 0
            || self.max_tools == 0
            || self.max_tool_calls == 0
            || self.max_tool_calls > self.max_tools
            || self.max_output_bytes == 0
            || self.max_reasoning_bytes == 0
            || self.catalog_max_age.is_zero()
            || self.max_request_nano_usd > self.max_campaign_nano_usd
        {
            return Err(OpenRouterAdapterError::InvalidProfile(
                "model capabilities and byte limits must be explicit",
            ));
        }
        self.reasoning.validate()?;
        Ok(())
    }

    fn validate_catalog_compatibility(&self) -> Result<(), OpenRouterAdapterError> {
        if self.catalog.model_id != self.model_id
            || self.catalog.upstream_provider != self.upstream_provider
            || self.context_size > self.catalog.context_length
            || !self.accepted_response_models.contains(&self.model_id)
            || !self
                .accepted_response_models
                .contains(&self.catalog.canonical_model)
            || self.max_prompt_nano_usd_per_token < self.catalog.prompt_nano_usd_per_token
            || self.max_completion_nano_usd_per_token < self.catalog.completion_nano_usd_per_token
        {
            return Err(OpenRouterAdapterError::CatalogProfileMismatch);
        }
        for effort in [
            &self.reasoning.low,
            &self.reasoning.high,
            &self.reasoning.max,
        ]
        .into_iter()
        .flatten()
        {
            if !self
                .catalog
                .reasoning
                .supported_efforts
                .as_ref()
                .is_some_and(|supported| supported.contains(effort))
            {
                return Err(OpenRouterAdapterError::CatalogProfileMismatch);
            }
        }
        if self.reasoning.provider_default.is_some()
            && (self.catalog.reasoning.supported_efforts.is_some()
                || self.catalog.reasoning.default_enabled
                || self.catalog.reasoning.mandatory
                || self.reasoning.provider_default != Some(ReasoningEffort::Low))
        {
            return Err(OpenRouterAdapterError::CatalogProfileMismatch);
        }
        if self.reasoning.supports_token_budget && !self.catalog.reasoning.supports_token_budget {
            return Err(OpenRouterAdapterError::CatalogProfileMismatch);
        }
        if self.tools_enabled
            && (!self.catalog.supported_parameters.contains("tools")
                || !self.catalog.supported_parameters.contains("tool_choice")
                || !self.catalog.tool_choice_modes.contains("required")
                || !self.catalog.tool_choice_modes.contains("function"))
        {
            return Err(OpenRouterAdapterError::CatalogProfileMismatch);
        }
        if self.structured_output_enabled
            && (!self
                .catalog
                .supported_parameters
                .contains("response_format")
                || !self
                    .catalog
                    .supported_parameters
                    .contains("structured_outputs"))
        {
            return Err(OpenRouterAdapterError::CatalogProfileMismatch);
        }
        Ok(())
    }

    fn validate_privacy(
        &self,
        require_public_authorization: bool,
    ) -> Result<(), OpenRouterAdapterError> {
        match (self.privacy_mode, self.content_scope) {
            (OpenRouterPrivacyMode::StrictZdr, _) => {
                if !self.catalog.zdr || !self.authorized_public_request_sha256.is_empty() {
                    return Err(OpenRouterAdapterError::InvalidProfile(
                        "strict ZDR profiles do not use the public-request allowlist",
                    ));
                }
            }
            (
                OpenRouterPrivacyMode::PublicSyntheticNonZdr,
                OpenRouterContentScope::PublicSynthetic,
            ) => {
                if (require_public_authorization
                    && self.authorized_public_request_sha256.is_empty())
                    || !self.model_id.ends_with(":free")
                    || self.max_prompt_nano_usd_per_token != 0
                    || self.max_completion_nano_usd_per_token != 0
                    || self.max_request_nano_usd != 0
                    || self.max_campaign_nano_usd != 0
                {
                    return Err(OpenRouterAdapterError::InvalidProfile(
                        "public non-ZDR use requires an exact free model and request allowlist",
                    ));
                }
            }
            (
                OpenRouterPrivacyMode::PublicSyntheticNonZdr,
                OpenRouterContentScope::OwnerAuthorizedPrivate,
            ) => return Err(OpenRouterAdapterError::NonZdrPrivateContent),
        }
        Ok(())
    }

    fn validate_catalog_freshness(&self, now_ms: i64) -> Result<(), OpenRouterAdapterError> {
        let maximum_age = i64::try_from(self.catalog_max_age.as_millis())
            .map_err(|_| OpenRouterAdapterError::InvalidProfile("catalog maximum age"))?;
        if now_ms < self.catalog.captured_at_ms
            || now_ms.saturating_sub(self.catalog.captured_at_ms) > maximum_age
        {
            return Err(OpenRouterAdapterError::StaleCatalogAttestation);
        }
        Ok(())
    }
}

/// Produce the explicit "unknown" sentinel required for remote providers
/// whose weight artifact is not available for local hashing. A catalog/page
/// hash must never be placed in `ModelIdentity::artifact_sha256`.
#[must_use]
pub fn remote_weight_artifact_unknown_sha256() -> Sha256Digest {
    Sha256Digest::hash(REMOTE_WEIGHT_ARTIFACT_UNKNOWN)
}

/// Parse and bind the three anonymous `OpenRouter` catalogs needed to attest one
/// exact model/provider endpoint. No credential is required or accepted.
pub fn attest_openrouter_catalogs(
    model_catalog: &[u8],
    endpoint_catalog: &[u8],
    zdr_catalog: &[u8],
    expected_model: &str,
    expected_provider: &str,
    captured_at_ms: i64,
) -> Result<OpenRouterCatalogAttestation, OpenRouterAdapterError> {
    if captured_at_ms < 0 {
        return Err(OpenRouterAdapterError::InvalidCatalogAttestation);
    }
    for (catalog, bytes) in [
        ("model", model_catalog.len()),
        ("endpoint", endpoint_catalog.len()),
        ("ZDR", zdr_catalog.len()),
    ] {
        if bytes > MAX_CATALOG_BYTES {
            return Err(OpenRouterAdapterError::CatalogTooLarge {
                catalog,
                bytes,
                maximum_bytes: MAX_CATALOG_BYTES,
            });
        }
    }
    let model: ModelCatalogEnvelope = serde_json::from_slice(model_catalog)?;
    let endpoints: EndpointCatalogEnvelope = serde_json::from_slice(endpoint_catalog)?;
    let zdr: ZdrCatalogEnvelope = serde_json::from_slice(zdr_catalog)?;
    if model.data.id != expected_model || endpoints.data.id != expected_model {
        return Err(OpenRouterAdapterError::CatalogModelMismatch);
    }
    let matching = endpoints
        .data
        .endpoints
        .iter()
        .filter(|endpoint| {
            endpoint.model_id == expected_model && endpoint.provider_name == expected_provider
        })
        .collect::<Vec<_>>();
    let [endpoint] = matching.as_slice() else {
        return Err(OpenRouterAdapterError::CatalogEndpointCount(matching.len()));
    };
    let zdr = zdr.data.iter().any(|candidate| {
        candidate.model_id == endpoint.model_id
            && candidate.provider_name == endpoint.provider_name
            && candidate.name == endpoint.name
            && candidate.tag == endpoint.tag
    });
    let model_parameters = model
        .data
        .supported_parameters
        .into_iter()
        .collect::<BTreeSet<_>>();
    let endpoint_parameters = endpoint
        .supported_parameters
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    if !endpoint_parameters.is_subset(&model_parameters) {
        return Err(OpenRouterAdapterError::CatalogParameterMismatch);
    }
    let context_length = u32::try_from(endpoint.context_length)
        .map_err(|_| OpenRouterAdapterError::InvalidCatalogAttestation)?;
    let max_completion_tokens = u32::try_from(endpoint.max_completion_tokens)
        .map_err(|_| OpenRouterAdapterError::InvalidCatalogAttestation)?;
    let status = i32::try_from(endpoint.status)
        .map_err(|_| OpenRouterAdapterError::InvalidCatalogAttestation)?;
    let attestation = OpenRouterCatalogAttestation {
        captured_at_ms,
        model_catalog_sha256: Sha256Digest::hash(model_catalog),
        endpoint_catalog_sha256: Sha256Digest::hash(endpoint_catalog),
        zdr_catalog_sha256: Sha256Digest::hash(zdr_catalog),
        model_id: model.data.id,
        canonical_model: model.data.canonical_slug,
        upstream_provider: endpoint.provider_name.clone(),
        endpoint_name: endpoint.name.clone(),
        provider_tag: endpoint.tag.clone(),
        context_length,
        max_completion_tokens,
        quantization: endpoint.quantization.clone(),
        prompt_nano_usd_per_token: parse_catalog_price(&endpoint.pricing.prompt)?,
        completion_nano_usd_per_token: parse_catalog_price(&endpoint.pricing.completion)?,
        supported_parameters: endpoint_parameters,
        reasoning: catalog_reasoning_attestation(model.data.reasoning),
        tool_choice_modes: [
            (endpoint.supports_tool_choice.required, "required"),
            (endpoint.supports_tool_choice.function, "function"),
        ]
        .into_iter()
        .filter(|(supported, _)| *supported)
        .map(|(_, name)| name.to_owned())
        .collect(),
        zdr,
        status,
    };
    attestation.validate()?;
    Ok(attestation)
}

fn catalog_reasoning_attestation(source: ModelCatalogReasoning) -> OpenRouterCatalogReasoning {
    OpenRouterCatalogReasoning {
        supported_efforts: source
            .supported_efforts
            .map(|efforts| efforts.into_iter().collect()),
        supports_token_budget: source.supports_max_tokens,
        mandatory: source.mandatory,
        default_enabled: source.default_enabled,
    }
}

fn parse_catalog_price(value: &str) -> Result<u64, OpenRouterAdapterError> {
    parse_scaled_decimal(value, 9).ok_or(OpenRouterAdapterError::InvalidCatalogPrice)
}

#[derive(Deserialize)]
struct ModelCatalogEnvelope {
    data: ModelCatalog,
}

#[derive(Deserialize)]
struct ModelCatalog {
    id: String,
    canonical_slug: String,
    supported_parameters: Vec<String>,
    reasoning: ModelCatalogReasoning,
}

#[derive(Deserialize)]
struct ModelCatalogReasoning {
    #[serde(default)]
    supported_efforts: Option<Vec<String>>,
    #[serde(default)]
    supports_max_tokens: bool,
    #[serde(default)]
    mandatory: bool,
    #[serde(default)]
    default_enabled: bool,
}

#[derive(Deserialize)]
struct EndpointCatalogEnvelope {
    data: EndpointCatalog,
}

#[derive(Deserialize)]
struct EndpointCatalog {
    id: String,
    endpoints: Vec<CatalogEndpoint>,
}

#[derive(Deserialize)]
struct ZdrCatalogEnvelope {
    data: Vec<CatalogEndpoint>,
}

#[derive(Deserialize)]
struct CatalogEndpoint {
    name: String,
    model_id: String,
    context_length: u64,
    pricing: CatalogPricing,
    provider_name: String,
    tag: String,
    quantization: String,
    max_completion_tokens: u64,
    supported_parameters: Vec<String>,
    supports_tool_choice: CatalogToolChoice,
    status: i64,
}

#[derive(Deserialize)]
struct CatalogPricing {
    prompt: String,
    completion: String,
}

#[derive(Deserialize)]
struct CatalogToolChoice {
    required: bool,
    function: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenRouterHttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub content_length: Option<String>,
    pub header_bytes: usize,
    pub body: Vec<u8>,
}

pub trait OpenRouterTransport {
    /// POST one exact request to the fixed `OpenRouter` chat-completions route.
    /// The transport receives a redacting secret value rather than a printable
    /// bearer string and must neither retain nor report it.
    fn post_chat_completion(
        &self,
        credential: &SecretValue,
        request_body: &[u8],
        limits: OpenRouterTransportLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<OpenRouterHttpResponse, OpenRouterTransportError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UreqOpenRouterTransport;

impl OpenRouterTransport for UreqOpenRouterTransport {
    fn post_chat_completion(
        &self,
        credential: &SecretValue,
        request_body: &[u8],
        limits: OpenRouterTransportLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<OpenRouterHttpResponse, OpenRouterTransportError> {
        if cancelled() {
            return Err(OpenRouterTransportError::CancelledBeforeDispatch);
        }
        if request_body.is_empty() || request_body.len() > limits.max_request_bytes {
            return Err(OpenRouterTransportError::InvalidRequestSize);
        }
        let secret = str::from_utf8(credential.expose())
            .map_err(|_| OpenRouterTransportError::InvalidCredentialEncoding)?;
        if secret.len() < 32
            || secret.len() > 512
            || !secret.starts_with("sk-or-v1-")
            || secret.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(OpenRouterTransportError::InvalidCredentialEncoding);
        }
        let mut bearer = Zeroizing::new(String::with_capacity(7 + secret.len()));
        bearer.push_str("Bearer ");
        bearer.push_str(secret);
        let config = Config::builder()
            .http_status_as_error(false)
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .max_response_header_size(limits.max_header_bytes)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .timeout_global(Some(limits.total_timeout))
            .timeout_connect(Some(limits.connect_timeout))
            .timeout_recv_response(Some(limits.response_timeout))
            .timeout_recv_body(Some(limits.body_timeout))
            .user_agent("LocalAI-Platform/0.1")
            .accept("application/json")
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let sent = agent
            .post(OPENROUTER_API_URL)
            .header("authorization", bearer.as_str())
            .header("content-type", "application/json")
            .header("x-openrouter-cache", "false")
            .header("x-openrouter-metadata", "enabled")
            .send(request_body)
            .map_err(|error| OpenRouterTransportError::Dispatched {
                diagnostic: ureq_diagnostic(&error),
            })?;
        if cancelled() {
            return Err(OpenRouterTransportError::CancelledAfterDispatch);
        }
        let (parts, mut body) = sent.into_parts();
        let status = parts.status.as_u16();
        let header_bytes = parts
            .headers
            .iter()
            .try_fold(0_usize, |total, (name, value)| {
                total
                    .checked_add(name.as_str().len())
                    .and_then(|next| next.checked_add(value.as_bytes().len()))
                    .and_then(|next| next.checked_add(4))
                    .ok_or(OpenRouterTransportError::HeaderOverflow)
            })?;
        if header_bytes > limits.max_header_bytes {
            return Err(OpenRouterTransportError::HeadersTooLarge);
        }
        let content_type = single_header(&parts.headers, "content-type")?;
        let content_length = single_header(&parts.headers, "content-length")?;
        if let Some(length) = content_length.as_deref() {
            let announced = length
                .parse::<u64>()
                .map_err(|_| OpenRouterTransportError::InvalidContentLength)?;
            if announced > limits.max_response_bytes {
                return Err(OpenRouterTransportError::ResponseTooLarge);
            }
        }
        let read_limit = limits
            .max_response_bytes
            .checked_add(1)
            .ok_or(OpenRouterTransportError::InvalidResponseLimit)?;
        let bytes =
            body.with_config()
                .limit(read_limit)
                .read_to_vec()
                .map_err(|error| match error {
                    ureq::Error::BodyExceedsLimit(_) => OpenRouterTransportError::ResponseTooLarge,
                    other => OpenRouterTransportError::Dispatched {
                        diagnostic: ureq_diagnostic(&other),
                    },
                })?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limits.max_response_bytes {
            return Err(OpenRouterTransportError::ResponseTooLarge);
        }
        if cancelled() {
            return Err(OpenRouterTransportError::CancelledAfterDispatch);
        }
        Ok(OpenRouterHttpResponse {
            status,
            content_type,
            content_length,
            header_bytes,
            body: bytes,
        })
    }
}

fn single_header(
    headers: &ureq::http::HeaderMap,
    name: &'static str,
) -> Result<Option<String>, OpenRouterTransportError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(OpenRouterTransportError::AmbiguousHeader(name));
    }
    value
        .to_str()
        .map(str::to_owned)
        .map(Some)
        .map_err(|_| OpenRouterTransportError::NonTextHeader(name))
}

const fn ureq_diagnostic(error: &ureq::Error) -> &'static str {
    match error {
        ureq::Error::StatusCode(_) => "status_code",
        ureq::Error::Http(_) => "http_request",
        ureq::Error::BadUri(_) => "bad_uri",
        ureq::Error::Protocol(_) => "http_protocol",
        ureq::Error::Io(_) => "io",
        ureq::Error::Timeout(_) => "timeout",
        ureq::Error::HostNotFound => "host_not_found",
        ureq::Error::RedirectFailed => "redirect_failed",
        ureq::Error::InvalidProxyUrl => "invalid_proxy",
        ureq::Error::ConnectionFailed => "connection_failed",
        ureq::Error::BodyExceedsLimit(_) => "body_limit",
        ureq::Error::TooManyRedirects => "redirect_limit",
        ureq::Error::Tls(_) => "tls",
        ureq::Error::LargeResponseHeader(_, _) => "header_limit",
        ureq::Error::TlsRequired => "tls_required",
        _ => "transport_other",
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum OpenRouterTransportError {
    #[error("request was cancelled before dispatch")]
    CancelledBeforeDispatch,
    #[error("request credential is not valid header text")]
    InvalidCredentialEncoding,
    #[error("request body is empty or exceeds its bound")]
    InvalidRequestSize,
    #[error("dispatched request failed with diagnostic {diagnostic}")]
    Dispatched { diagnostic: &'static str },
    #[error("request was cancelled after dispatch")]
    CancelledAfterDispatch,
    #[error("response headers overflowed their accounting bound")]
    HeaderOverflow,
    #[error("response headers exceed their configured bound")]
    HeadersTooLarge,
    #[error("response contains duplicate {0} headers")]
    AmbiguousHeader(&'static str),
    #[error("response contains a non-text {0} header")]
    NonTextHeader(&'static str),
    #[error("response content length is invalid")]
    InvalidContentLength,
    #[error("response size limit overflowed")]
    InvalidResponseLimit,
    #[error("response body exceeds its configured bound")]
    ResponseTooLarge,
}

impl OpenRouterTransportError {
    const fn may_have_dispatched(&self) -> bool {
        !matches!(
            self,
            Self::CancelledBeforeDispatch
                | Self::InvalidCredentialEncoding
                | Self::InvalidRequestSize
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenRouterUsageEvidence {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub reasoning_tokens: u64,
    pub cached_input_tokens: u64,
    pub cost_nano_usd: u64,
    pub upstream_cost_nano_usd: Option<u64>,
    pub byok: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenRouterTelemetry {
    pub request_id: MessageId,
    pub request_sha256: Sha256Digest,
    pub response_sha256: Sha256Digest,
    pub generation_id: String,
    pub returned_model: String,
    pub upstream_provider: String,
    pub privacy_mode: OpenRouterPrivacyMode,
    pub provider_reasoning_effort: Option<String>,
    pub usage: OpenRouterUsageEvidence,
    pub campaign_cost_nano_usd: u64,
}

/// Exact, side-effect-free dispatch material to retain before hosted egress.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenRouterDispatchAdmission {
    pub admission: HostedModelRequestAdmission,
    pub routing_profile_evidence: Vec<u8>,
    pub provider_request: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenRouterFailureDisposition {
    BeforeDispatch,
    DispatchedUsageKnown,
    DispatchedOutcomeUnknown,
}

pub struct OpenRouterAdapter<'a, T> {
    profile: OpenRouterProfile,
    vault: &'a mut CredentialVault,
    credential_handle_id: CredentialHandleId,
    transport: T,
    campaign_input_tokens: u64,
    campaign_output_tokens: u64,
    campaign_cost_nano_usd: u64,
    last_telemetry: Option<OpenRouterTelemetry>,
    last_provider_response: Option<Vec<u8>>,
}

impl<'a, T: OpenRouterTransport> OpenRouterAdapter<'a, T> {
    /// Bind an exact hosted profile to one scoped vault handle and transport.
    pub fn new(
        profile: OpenRouterProfile,
        vault: &'a mut CredentialVault,
        credential_handle_id: CredentialHandleId,
        transport: T,
    ) -> Result<Self, OpenRouterAdapterError> {
        profile.validate()?;
        Ok(Self {
            profile,
            vault,
            credential_handle_id,
            transport,
            campaign_input_tokens: 0,
            campaign_output_tokens: 0,
            campaign_cost_nano_usd: 0,
            last_telemetry: None,
            last_provider_response: None,
        })
    }

    #[must_use]
    pub const fn last_telemetry(&self) -> Option<&OpenRouterTelemetry> {
        self.last_telemetry.as_ref()
    }

    #[must_use]
    pub fn last_provider_response(&self) -> Option<&[u8]> {
        self.last_provider_response.as_deref()
    }

    /// Render and bind the exact request and routing profile without resolving
    /// a credential or performing network I/O.
    pub fn prepare_dispatch_admission(
        &self,
        request: &ModelRequest,
    ) -> Result<OpenRouterDispatchAdmission, OpenRouterAdapterError> {
        let prepared = self.prepare_request_material(request)?;
        let routing_profile_evidence = openrouter_routing_profile_evidence(&self.profile)?;
        Ok(OpenRouterDispatchAdmission {
            admission: HostedModelRequestAdmission {
                provider: OPENROUTER_PROVIDER.to_owned(),
                upstream_provider: self.profile.upstream_provider.clone(),
                provider_model: self.profile.model_id.clone(),
                routing_profile_sha256: Sha256Digest::hash(&routing_profile_evidence),
                provider_request_sha256: prepared.sha256,
                request_budget_nano_usd: self.profile.max_request_nano_usd,
                campaign_budget_nano_usd: self.profile.max_campaign_nano_usd,
            },
            routing_profile_evidence,
            provider_request: prepared.body,
        })
    }

    /// Convert the last accepted provider usage block into provider-neutral
    /// durable evidence. This remains available when a post-response local cost
    /// check rejects use of the result.
    pub fn hosted_usage_evidence(
        &self,
    ) -> Result<Option<HostedModelUsageEvidence>, OpenRouterAdapterError> {
        let Some(telemetry) = self.last_telemetry.as_ref() else {
            return Ok(None);
        };
        let routing_profile = openrouter_routing_profile_evidence(&self.profile)?;
        Ok(Some(HostedModelUsageEvidence {
            provider: OPENROUTER_PROVIDER.to_owned(),
            upstream_provider: telemetry.upstream_provider.clone(),
            requested_model: self.profile.model_id.clone(),
            returned_model: telemetry.returned_model.clone(),
            generation_id: telemetry.generation_id.clone(),
            routing_profile_sha256: Sha256Digest::hash(&routing_profile),
            provider_request_sha256: telemetry.request_sha256,
            provider_response_sha256: telemetry.response_sha256,
            input_tokens: telemetry.usage.input_tokens,
            output_tokens: telemetry.usage.output_tokens,
            reasoning_tokens: telemetry.usage.reasoning_tokens,
            cached_input_tokens: telemetry.usage.cached_input_tokens,
            cost_nano_usd: telemetry.usage.cost_nano_usd,
            upstream_cost_nano_usd: telemetry.usage.upstream_cost_nano_usd,
            byok: telemetry.usage.byok,
        }))
    }

    #[must_use]
    pub fn failure_disposition(
        &self,
        error: &OpenRouterAdapterError,
    ) -> OpenRouterFailureDisposition {
        if self.last_telemetry.is_some() {
            OpenRouterFailureDisposition::DispatchedUsageKnown
        } else if self.last_provider_response.is_some()
            || matches!(error, OpenRouterAdapterError::OutcomeUnknown { .. })
        {
            OpenRouterFailureDisposition::DispatchedOutcomeUnknown
        } else {
            OpenRouterFailureDisposition::BeforeDispatch
        }
    }

    fn infer_inner(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, OpenRouterAdapterError> {
        self.last_telemetry = None;
        self.last_provider_response = None;
        let prepared = self.prepare_request(request)?;
        let response = self.dispatch_request(request, &prepared, cancelled)?;
        self.last_provider_response = Some(response.body.clone());
        self.accept_response(request, &prepared, &response)
    }

    fn prepare_request(
        &self,
        request: &ModelRequest,
    ) -> Result<PreparedRequest, OpenRouterAdapterError> {
        if self.campaign_cost_nano_usd >= self.profile.max_campaign_nano_usd
            && self.profile.max_campaign_nano_usd != 0
        {
            return Err(OpenRouterAdapterError::CampaignBudgetExhausted);
        }
        self.prepare_request_material(request)
    }

    fn prepare_request_material(
        &self,
        request: &ModelRequest,
    ) -> Result<PreparedRequest, OpenRouterAdapterError> {
        if request.session_id != self.profile.authorized_session_id {
            return Err(OpenRouterAdapterError::SessionMismatch);
        }
        let rendered = render_request(&self.profile, request)?;
        let request_body = serde_json::to_vec(&rendered.body)?;
        if request_body.len() > self.profile.transport_limits.max_request_bytes {
            return Err(OpenRouterAdapterError::RequestTooLarge);
        }
        let request_sha256 = Sha256Digest::hash(&request_body);
        if self.profile.privacy_mode == OpenRouterPrivacyMode::PublicSyntheticNonZdr
            && !self
                .profile
                .authorized_public_request_sha256
                .contains(&request_sha256)
        {
            return Err(OpenRouterAdapterError::PublicRequestNotAuthorized { request_sha256 });
        }
        Ok(PreparedRequest {
            body: request_body,
            sha256: request_sha256,
            validators: rendered.validators,
            tool_names: rendered.tool_names,
        })
    }

    fn dispatch_request(
        &mut self,
        request: &ModelRequest,
        prepared: &PreparedRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<OpenRouterHttpResponse, OpenRouterAdapterError> {
        if cancelled() {
            return Err(OpenRouterAdapterError::CancelledBeforeCredentialResolution);
        }
        let now_ms = current_time_ms()?;
        self.profile.validate_catalog_freshness(now_ms)?;
        let credential = self.vault.resolve_field(
            self.credential_handle_id,
            OPENROUTER_ADAPTER,
            OPENROUTER_OPERATION,
            OPENROUTER_CREDENTIAL_FIELD,
            now_ms,
        )?;
        let response = self.transport.post_chat_completion(
            &credential,
            &prepared.body,
            self.profile.transport_limits,
            cancelled,
        );
        drop(credential);
        response.map_err(|error| {
            if error.may_have_dispatched() {
                OpenRouterAdapterError::OutcomeUnknown {
                    request_id: request.request_id,
                    request_sha256: prepared.sha256,
                    diagnostic: error.to_string(),
                }
            } else {
                OpenRouterAdapterError::Transport(error)
            }
        })
    }

    fn accept_response(
        &mut self,
        request: &ModelRequest,
        prepared: &PreparedRequest,
        response: &OpenRouterHttpResponse,
    ) -> Result<ModelResponse, OpenRouterAdapterError> {
        validate_http_response(&self.profile, response)?;
        if !(200..=299).contains(&response.status) {
            return Err(OpenRouterAdapterError::HttpStatus {
                status: response.status,
                body_bytes: response.body.len(),
                body_sha256: Sha256Digest::hash(&response.body),
            });
        }
        let parsed = parse_response(
            &self.profile,
            request,
            &prepared.validators,
            &prepared.tool_names,
            &response.body,
        )?;
        let campaign_cost = self.account_usage(&parsed.usage)?;
        let model_response = ModelResponse {
            request_id: request.request_id,
            model: self.profile.identity.clone(),
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text(parsed.content)],
                reasoning_content: parsed.reasoning.clone(),
                tool_calls: parsed.tool_calls,
            },
            usage: TokenUsage {
                input_tokens: parsed.usage.input_tokens,
                output_tokens: parsed.usage.output_tokens,
            },
            finish_reason: parsed.finish_reason,
            incomplete_tool_calls: parsed.incomplete_tool_calls,
            retained_reasoning_sha256: parsed
                .reasoning
                .as_deref()
                .map(|reasoning| Sha256Digest::hash(reasoning.as_bytes())),
        };
        self.last_telemetry = Some(OpenRouterTelemetry {
            request_id: request.request_id,
            request_sha256: prepared.sha256,
            response_sha256: Sha256Digest::hash(&response.body),
            generation_id: parsed.generation_id,
            returned_model: parsed.returned_model,
            upstream_provider: parsed.upstream_provider,
            privacy_mode: self.profile.privacy_mode,
            provider_reasoning_effort: self
                .profile
                .reasoning
                .provider_effort(request.reasoning_effort)
                .map(str::to_owned),
            usage: parsed.usage.clone(),
            campaign_cost_nano_usd: campaign_cost,
        });
        if parsed.usage.cost_nano_usd > self.profile.max_request_nano_usd {
            return Err(OpenRouterAdapterError::RequestCostExceeded {
                observed_nano_usd: parsed.usage.cost_nano_usd,
                maximum_nano_usd: self.profile.max_request_nano_usd,
            });
        }
        if campaign_cost > self.profile.max_campaign_nano_usd {
            return Err(OpenRouterAdapterError::CampaignCostExceeded {
                observed_nano_usd: campaign_cost,
                maximum_nano_usd: self.profile.max_campaign_nano_usd,
            });
        }
        Ok(model_response)
    }

    fn account_usage(
        &mut self,
        usage: &OpenRouterUsageEvidence,
    ) -> Result<u64, OpenRouterAdapterError> {
        let campaign_cost = self
            .campaign_cost_nano_usd
            .checked_add(usage.cost_nano_usd)
            .ok_or(OpenRouterAdapterError::UsageOverflow)?;
        self.campaign_input_tokens = self
            .campaign_input_tokens
            .checked_add(usage.input_tokens)
            .ok_or(OpenRouterAdapterError::UsageOverflow)?;
        self.campaign_output_tokens = self
            .campaign_output_tokens
            .checked_add(usage.output_tokens)
            .ok_or(OpenRouterAdapterError::UsageOverflow)?;
        self.campaign_cost_nano_usd = campaign_cost;
        Ok(campaign_cost)
    }
}

#[derive(Default)]
struct ProviderToolNames {
    canonical_to_provider: HashMap<String, String>,
    provider_to_canonical: HashMap<String, String>,
}

impl ProviderToolNames {
    fn compile(request: &ModelRequest) -> Result<Self, OpenRouterAdapterError> {
        let canonical_names = request
            .tools
            .iter()
            .map(|tool| tool.name.as_str())
            .chain(request.historical_tool_names.iter().map(String::as_str))
            .collect::<BTreeSet<_>>();
        let mut compiled = Self {
            canonical_to_provider: HashMap::with_capacity(canonical_names.len()),
            provider_to_canonical: HashMap::with_capacity(canonical_names.len()),
        };
        for canonical in canonical_names {
            let provider = provider_tool_name(canonical);
            if let Some(existing) = compiled.provider_to_canonical.get(&provider)
                && existing != canonical
            {
                return Err(OpenRouterAdapterError::ToolNameAliasCollision {
                    first: existing.clone(),
                    second: canonical.to_owned(),
                });
            }
            compiled
                .canonical_to_provider
                .insert(canonical.to_owned(), provider.clone());
            compiled
                .provider_to_canonical
                .insert(provider, canonical.to_owned());
        }
        Ok(compiled)
    }

    fn provider_name<'a>(&'a self, canonical: &str) -> Result<&'a str, OpenRouterAdapterError> {
        self.canonical_to_provider
            .get(canonical)
            .map(String::as_str)
            .ok_or_else(|| OpenRouterAdapterError::InvalidToolDefinition(canonical.to_owned()))
    }

    fn canonical_name<'a>(&'a self, provider: &str) -> Result<&'a str, OpenRouterAdapterError> {
        self.provider_to_canonical
            .get(provider)
            .map(String::as_str)
            .ok_or_else(|| OpenRouterAdapterError::UndeclaredTool(provider.to_owned()))
    }
}

fn provider_tool_name(canonical: &str) -> String {
    const MAX_PROVIDER_NAME_BYTES: usize = 64;
    const READABLE_PREFIX_BYTES: usize = 27;
    const HASH_HEX_BYTES: usize = 32;

    if canonical.len() <= MAX_PROVIDER_NAME_BYTES
        && canonical
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        canonical.to_owned()
    } else {
        let mut readable = canonical
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') {
                    char::from(byte)
                } else {
                    '_'
                }
            })
            .collect::<String>();
        readable.truncate(READABLE_PREFIX_BYTES);
        let readable = readable.trim_matches(['_', '-']);
        let readable = if readable.is_empty() {
            "tool"
        } else {
            readable
        };
        let digest = Sha256Digest::hash(canonical.as_bytes()).to_string();
        format!("lai_{readable}_{}", &digest[..HASH_HEX_BYTES])
    }
}

struct PreparedRequest {
    body: Vec<u8>,
    sha256: Sha256Digest,
    validators: HashMap<String, ToolSchemaValidator>,
    tool_names: ProviderToolNames,
}

impl<T: OpenRouterTransport> ModelAdapter for OpenRouterAdapter<'_, T> {
    type Error = OpenRouterAdapterError;

    fn identity(&self) -> &ModelIdentity {
        &self.profile.identity
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.infer_inner(request, cancelled)
    }
}

/// Hash the exact JSON body that the adapter would send for a request. This is
/// the controller authorization primitive for public/synthetic non-ZDR calls.
pub fn openrouter_request_sha256(
    profile: &OpenRouterProfile,
    request: &ModelRequest,
) -> Result<Sha256Digest, OpenRouterAdapterError> {
    profile.validate_inner(false)?;
    let rendered = render_request(profile, request)?;
    Ok(Sha256Digest::hash(&serde_json::to_vec(&rendered.body)?))
}

/// Canonically serialize every routing, privacy, capability, transport, and
/// cost field that can affect an admitted `OpenRouter` request. Credential
/// handles and secret material are deliberately excluded.
pub fn openrouter_routing_profile_evidence(
    profile: &OpenRouterProfile,
) -> Result<Vec<u8>, OpenRouterAdapterError> {
    profile.validate()?;
    let catalog_max_age_ms = bounded_duration_ms(profile.catalog_max_age)?;
    let total_timeout_ms = bounded_duration_ms(profile.transport_limits.total_timeout)?;
    let connect_timeout_ms = bounded_duration_ms(profile.transport_limits.connect_timeout)?;
    let response_timeout_ms = bounded_duration_ms(profile.transport_limits.response_timeout)?;
    let body_timeout_ms = bounded_duration_ms(profile.transport_limits.body_timeout)?;
    Ok(serde_json::to_vec(&json!({
        "schema": "local-ai.openrouter-routing-profile.v1",
        "provider": OPENROUTER_PROVIDER,
        "adapter": OPENROUTER_ADAPTER,
        "operation": OPENROUTER_OPERATION,
        "api_url": OPENROUTER_API_URL,
        "identity": &profile.identity,
        "authorized_session_id": profile.authorized_session_id,
        "content_scope": match profile.content_scope {
            OpenRouterContentScope::OwnerAuthorizedPrivate => "owner_authorized_private",
            OpenRouterContentScope::PublicSynthetic => "public_synthetic",
        },
        "privacy_mode": match profile.privacy_mode {
            OpenRouterPrivacyMode::StrictZdr => "strict_zdr",
            OpenRouterPrivacyMode::PublicSyntheticNonZdr => "public_synthetic_non_zdr",
        },
        "model_id": &profile.model_id,
        "accepted_response_models": &profile.accepted_response_models,
        "upstream_provider": &profile.upstream_provider,
        "catalog": {
            "captured_at_ms": profile.catalog.captured_at_ms,
            "model_catalog_sha256": profile.catalog.model_catalog_sha256,
            "endpoint_catalog_sha256": profile.catalog.endpoint_catalog_sha256,
            "zdr_catalog_sha256": profile.catalog.zdr_catalog_sha256,
            "model_id": &profile.catalog.model_id,
            "canonical_model": &profile.catalog.canonical_model,
            "upstream_provider": &profile.catalog.upstream_provider,
            "endpoint_name": &profile.catalog.endpoint_name,
            "provider_tag": &profile.catalog.provider_tag,
            "context_length": profile.catalog.context_length,
            "max_completion_tokens": profile.catalog.max_completion_tokens,
            "quantization": &profile.catalog.quantization,
            "prompt_nano_usd_per_token": profile.catalog.prompt_nano_usd_per_token,
            "completion_nano_usd_per_token": profile.catalog.completion_nano_usd_per_token,
            "supported_parameters": &profile.catalog.supported_parameters,
            "reasoning": {
                "supported_efforts": &profile.catalog.reasoning.supported_efforts,
                "supports_token_budget": profile.catalog.reasoning.supports_token_budget,
                "mandatory": profile.catalog.reasoning.mandatory,
                "default_enabled": profile.catalog.reasoning.default_enabled,
            },
            "tool_choice_modes": &profile.catalog.tool_choice_modes,
            "zdr": profile.catalog.zdr,
            "status": profile.catalog.status,
        },
        "catalog_max_age_ms": catalog_max_age_ms,
        "context_size": profile.context_size,
        "reasoning": {
            "low": &profile.reasoning.low,
            "high": &profile.reasoning.high,
            "max": &profile.reasoning.max,
            "provider_default": profile.reasoning.provider_default,
            "supports_token_budget": profile.reasoning.supports_token_budget,
        },
        "tools_enabled": profile.tools_enabled,
        "structured_output_enabled": profile.structured_output_enabled,
        "max_tools": profile.max_tools,
        "max_tool_calls": profile.max_tool_calls,
        "max_output_bytes": profile.max_output_bytes,
        "max_reasoning_bytes": profile.max_reasoning_bytes,
        "tool_schema_limits": {
            "max_schema_bytes": profile.tool_schema_limits.max_schema_bytes,
            "max_schema_nodes": profile.tool_schema_limits.max_schema_nodes,
            "max_schema_depth": profile.tool_schema_limits.max_schema_depth,
            "max_argument_bytes": profile.tool_schema_limits.max_argument_bytes,
            "max_regex_bytes": profile.tool_schema_limits.max_regex_bytes,
            "max_regex_dfa_bytes": profile.tool_schema_limits.max_regex_dfa_bytes,
        },
        "transport_limits": {
            "max_request_bytes": profile.transport_limits.max_request_bytes,
            "max_response_bytes": profile.transport_limits.max_response_bytes,
            "max_header_bytes": profile.transport_limits.max_header_bytes,
            "total_timeout_ms": total_timeout_ms,
            "connect_timeout_ms": connect_timeout_ms,
            "response_timeout_ms": response_timeout_ms,
            "body_timeout_ms": body_timeout_ms,
        },
        "max_prompt_nano_usd_per_token": profile.max_prompt_nano_usd_per_token,
        "max_completion_nano_usd_per_token": profile.max_completion_nano_usd_per_token,
        "max_request_nano_usd": profile.max_request_nano_usd,
        "max_campaign_nano_usd": profile.max_campaign_nano_usd,
        "authorized_public_request_sha256": &profile.authorized_public_request_sha256,
    }))?)
}

pub fn openrouter_routing_profile_sha256(
    profile: &OpenRouterProfile,
) -> Result<Sha256Digest, OpenRouterAdapterError> {
    Ok(Sha256Digest::hash(&openrouter_routing_profile_evidence(
        profile,
    )?))
}

fn bounded_duration_ms(duration: Duration) -> Result<u64, OpenRouterAdapterError> {
    u64::try_from(duration.as_millis())
        .map_err(|_| OpenRouterAdapterError::InvalidProfile("duration exceeds u64 milliseconds"))
}

struct RenderedRequest {
    body: Value,
    validators: HashMap<String, ToolSchemaValidator>,
    tool_names: ProviderToolNames,
}

fn render_request(
    profile: &OpenRouterProfile,
    request: &ModelRequest,
) -> Result<RenderedRequest, OpenRouterAdapterError> {
    let provider_reasoning_effort = validate_model_request(profile, request)?;
    let validators = compile_tools(profile, request)?;
    let historical_names = validate_historical_names(request)?;
    let tool_names = ProviderToolNames::compile(request)?;
    let messages = render_messages(
        profile,
        request,
        &validators,
        &historical_names,
        &tool_names,
    )?;
    let (tools, constrained) = render_tools(request, &validators, &tool_names)?;
    let body = build_request_body(
        profile,
        request,
        provider_reasoning_effort,
        messages,
        tools,
        constrained,
        &tool_names,
    )?;
    Ok(RenderedRequest {
        body,
        validators,
        tool_names,
    })
}

fn validate_model_request<'a>(
    profile: &'a OpenRouterProfile,
    request: &ModelRequest,
) -> Result<Option<&'a str>, OpenRouterAdapterError> {
    request.sampling.validate()?;
    if request.messages.is_empty() {
        return Err(OpenRouterAdapterError::EmptyMessages);
    }
    if request.max_output_tokens == 0
        || request.context_budget_tokens == 0
        || request.context_budget_tokens > profile.context_size
        || request.max_output_tokens > request.context_budget_tokens
        || request.max_output_tokens > profile.catalog.max_completion_tokens
    {
        return Err(OpenRouterAdapterError::InvalidTokenBudget);
    }
    let provider_reasoning_effort = profile.reasoning.provider_effort(request.reasoning_effort);
    if provider_reasoning_effort.is_none()
        && !profile
            .reasoning
            .uses_provider_default(request.reasoning_effort)
    {
        return Err(OpenRouterAdapterError::UnsupportedReasoningEffort);
    }
    if request.max_reasoning_tokens.is_some() && !profile.reasoning.supports_token_budget {
        return Err(OpenRouterAdapterError::UnsupportedReasoningBudget);
    }
    if request
        .max_reasoning_tokens
        .is_some_and(|tokens| tokens > request.max_output_tokens)
    {
        return Err(OpenRouterAdapterError::InvalidReasoningTokenBudget);
    }
    if !profile.tools_enabled
        && (!request.tools.is_empty() || request.tool_call_constraint.is_some())
    {
        return Err(OpenRouterAdapterError::ToolsNotQualified);
    }
    if !profile.structured_output_enabled && request.output_constraint.is_some() {
        return Err(OpenRouterAdapterError::StructuredOutputNotQualified);
    }
    if request.output_constraint.is_some()
        && (!request.tools.is_empty() || request.tool_call_constraint.is_some())
    {
        return Err(OpenRouterAdapterError::OutputConstraintWithTools);
    }
    Ok(provider_reasoning_effort)
}

fn build_request_body(
    profile: &OpenRouterProfile,
    request: &ModelRequest,
    provider_reasoning_effort: Option<&str>,
    messages: Vec<Value>,
    tools: Vec<Value>,
    constrained: bool,
    tool_names: &ProviderToolNames,
) -> Result<Value, OpenRouterAdapterError> {
    let mut body = Map::new();
    let mut gateway_serial_tool_control = false;
    body.insert("model".to_owned(), json!(profile.model_id));
    body.insert("messages".to_owned(), Value::Array(messages));
    body.insert("stream".to_owned(), Value::Bool(false));
    body.insert("max_tokens".to_owned(), json!(request.max_output_tokens));
    body.insert(
        "temperature".to_owned(),
        json!(f64::from(request.sampling.temperature_milli) / 1_000.0),
    );
    body.insert(
        "top_p".to_owned(),
        json!(f64::from(request.sampling.top_p_milli) / 1_000.0),
    );
    // Never permit a hosted intermediary to remove or truncate retained
    // controller context. If the exact route cannot fit the request, the
    // provider must fail and leave a durable terminal result instead.
    body.insert(
        "plugins".to_owned(),
        json!([{"id": "context-compression", "enabled": false}]),
    );
    if let Some(tokens) = request.max_reasoning_tokens {
        let mut reasoning = Map::new();
        reasoning.insert("max_tokens".to_owned(), json!(tokens));
        reasoning.insert("exclude".to_owned(), Value::Bool(false));
        body.insert("reasoning".to_owned(), Value::Object(reasoning));
    } else if let Some(provider_reasoning_effort) = provider_reasoning_effort {
        let mut reasoning = Map::new();
        reasoning.insert("effort".to_owned(), json!(provider_reasoning_effort));
        reasoning.insert("exclude".to_owned(), Value::Bool(false));
        body.insert("reasoning".to_owned(), Value::Object(reasoning));
    }
    if !tools.is_empty() {
        body.insert("tools".to_owned(), Value::Array(tools));
        let tool_choice = match (&request.tool_call_constraint, constrained) {
            (Some(constraint), true) => json!({
                "type": "function",
                "function": {"name": tool_names.provider_name(&constraint.name)?}
            }),
            _ => Value::String("required".to_owned()),
        };
        body.insert("tool_choice".to_owned(), tool_choice);
        // OpenRouter exposes `parallel_tool_calls` as a gateway-level chat
        // completion control even though individual endpoint catalogs may omit
        // it from `supported_parameters`. A single-call controller must send
        // the control explicitly; otherwise the gateway default allows the
        // model to return multiple calls that cannot settle atomically in one
        // durable turn. The response parser remains fail-closed if an upstream
        // endpoint ignores the request.
        if profile.max_tool_calls == 1
            || profile
                .catalog
                .supported_parameters
                .contains("parallel_tool_calls")
        {
            body.insert("parallel_tool_calls".to_owned(), Value::Bool(false));
            gateway_serial_tool_control = profile.max_tool_calls == 1
                && !profile
                    .catalog
                    .supported_parameters
                    .contains("parallel_tool_calls");
        }
    }
    if let Some(constraint) = &request.output_constraint {
        ToolSchemaValidator::compile(&constraint.json_schema, profile.tool_schema_limits)
            .map_err(OpenRouterAdapterError::InvalidOutputSchema)?;
        body.insert(
            "response_format".to_owned(),
            json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "local_ai_constrained_response",
                    "strict": true,
                    "schema": constraint.json_schema
                }
            }),
        );
    }
    body.insert(
        "provider".to_owned(),
        json!({
            "order": [profile.upstream_provider],
            "only": [profile.upstream_provider],
            "allow_fallbacks": false,
            // The exact endpoint and every model-facing parameter are already
            // checked against the retained catalog attestation above. Do not
            // ask OpenRouter to filter that pinned endpoint on its gateway-level
            // serial-call control when the endpoint catalog omits the field.
            "require_parameters": !gateway_serial_tool_control,
            "data_collection": "deny",
            "zdr": profile.privacy_mode == OpenRouterPrivacyMode::StrictZdr,
            "max_price": {
                "prompt": price_per_million(profile.max_prompt_nano_usd_per_token)?,
                "completion": price_per_million(profile.max_completion_nano_usd_per_token)?
            }
        }),
    );
    Ok(Value::Object(body))
}

fn compile_tools(
    profile: &OpenRouterProfile,
    request: &ModelRequest,
) -> Result<HashMap<String, ToolSchemaValidator>, OpenRouterAdapterError> {
    let mut validators = HashMap::with_capacity(request.tools.len());
    if request.tools.len() > profile.max_tools {
        return Err(OpenRouterAdapterError::TooManyToolDefinitions);
    }
    for tool in &request.tools {
        if tool.name.is_empty()
            || tool.name.len() > 128
            || !tool
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            || tool.description.len() > MAX_TOOL_DESCRIPTION_BYTES
        {
            return Err(OpenRouterAdapterError::InvalidToolDefinition(
                tool.name.clone(),
            ));
        }
        let validator =
            ToolSchemaValidator::compile(&tool.input_schema, profile.tool_schema_limits)
                .map_err(OpenRouterAdapterError::InvalidToolSchema)?;
        if validators.insert(tool.name.clone(), validator).is_some() {
            return Err(OpenRouterAdapterError::DuplicateTool(tool.name.clone()));
        }
    }
    Ok(validators)
}

fn validate_historical_names(
    request: &ModelRequest,
) -> Result<HashSet<&str>, OpenRouterAdapterError> {
    if request.historical_tool_names.len() > 128 {
        return Err(OpenRouterAdapterError::TooManyHistoricalToolNames);
    }
    let present = request
        .messages
        .iter()
        .flat_map(|message| &message.tool_calls)
        .map(|call| call.name.as_str())
        .collect::<HashSet<_>>();
    let mut result = HashSet::with_capacity(request.historical_tool_names.len());
    for name in &request.historical_tool_names {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(OpenRouterAdapterError::InvalidHistoricalToolName(
                name.clone(),
            ));
        }
        if !present.contains(name.as_str()) {
            return Err(OpenRouterAdapterError::HistoricalToolNameAbsent(
                name.clone(),
            ));
        }
        if !result.insert(name.as_str()) {
            return Err(OpenRouterAdapterError::DuplicateHistoricalToolName(
                name.clone(),
            ));
        }
    }
    Ok(result)
}

fn render_messages(
    profile: &OpenRouterProfile,
    request: &ModelRequest,
    validators: &HashMap<String, ToolSchemaValidator>,
    historical_names: &HashSet<&str>,
    tool_names: &ProviderToolNames,
) -> Result<Vec<Value>, OpenRouterAdapterError> {
    let mut rendered = Vec::with_capacity(request.messages.len());
    let mut outstanding = HashSet::new();
    for (index, message) in request.messages.iter().enumerate() {
        match message.role {
            ModelRole::System | ModelRole::User => {
                reject_message_metadata(message, index)?;
                rendered.push(json!({
                    "role": role_name(message.role),
                    "content": text_content(message, index)?
                }));
            }
            ModelRole::Assistant => {
                let mut object = Map::new();
                object.insert("role".to_owned(), json!("assistant"));
                object.insert("content".to_owned(), json!(text_content(message, index)?));
                if let Some(reasoning) = &message.reasoning_content {
                    if reasoning.len() > profile.max_reasoning_bytes {
                        return Err(OpenRouterAdapterError::ReasoningTooLarge);
                    }
                    object.insert("reasoning".to_owned(), json!(reasoning));
                }
                if !message.tool_calls.is_empty() {
                    if !profile.tools_enabled || message.tool_calls.len() > profile.max_tool_calls {
                        return Err(OpenRouterAdapterError::TooManyToolCalls);
                    }
                    let mut calls = Vec::with_capacity(message.tool_calls.len());
                    for call in &message.tool_calls {
                        if !validators.contains_key(&call.name)
                            && !historical_names.contains(call.name.as_str())
                        {
                            return Err(OpenRouterAdapterError::UndeclaredTool(call.name.clone()));
                        }
                        if !outstanding.insert(call.call_id) {
                            return Err(OpenRouterAdapterError::DuplicateCallId(call.call_id));
                        }
                        calls.push(json!({
                            "id": call.call_id.to_string(),
                            "type": "function",
                            "function": {
                                "name": tool_names.provider_name(&call.name)?,
                                "arguments": serde_json::to_string(&call.arguments)?
                            }
                        }));
                    }
                    object.insert("tool_calls".to_owned(), Value::Array(calls));
                }
                rendered.push(Value::Object(object));
            }
            ModelRole::Tool => {
                if message.reasoning_content.is_some() || !message.tool_calls.is_empty() {
                    return Err(OpenRouterAdapterError::UnsupportedMessage { index });
                }
                let [ContentPart::ToolResult { call_id, result }] = message.content.as_slice()
                else {
                    return Err(OpenRouterAdapterError::UnsupportedMessage { index });
                };
                if !outstanding.remove(call_id) {
                    return Err(OpenRouterAdapterError::UnknownToolResult(*call_id));
                }
                rendered.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id.to_string(),
                    "content": serde_json::to_string(result)?
                }));
            }
        }
    }
    if let Some(call_id) = outstanding.into_iter().next() {
        return Err(OpenRouterAdapterError::MissingToolResult(call_id));
    }
    Ok(rendered)
}

fn render_tools(
    request: &ModelRequest,
    validators: &HashMap<String, ToolSchemaValidator>,
    tool_names: &ProviderToolNames,
) -> Result<(Vec<Value>, bool), OpenRouterAdapterError> {
    if let Some(constraint) = &request.tool_call_constraint {
        let definition = request
            .tools
            .iter()
            .find(|tool| tool.name == constraint.name)
            .ok_or_else(|| {
                OpenRouterAdapterError::InvalidToolCallConstraint(constraint.name.clone())
            })?;
        validators
            .get(&constraint.name)
            .ok_or_else(|| {
                OpenRouterAdapterError::InvalidToolCallConstraint(constraint.name.clone())
            })?
            .validate(&constraint.arguments)
            .map_err(OpenRouterAdapterError::InvalidToolArguments)?;
        return Ok((
            vec![json!({
                "type": "function",
                "function": {
                    "name": tool_names.provider_name(&definition.name)?,
                    "description": definition.description,
                    "parameters": constraint.exact_input_schema()
                }
            })],
            true,
        ));
    }
    Ok((
        request
            .tools
            .iter()
            .map(|tool| {
                Ok(json!({
                    "type": "function",
                    "function": {
                        "name": tool_names.provider_name(&tool.name)?,
                        "description": tool.description,
                        "parameters": local_ai_core::tool_numbered::wire_schema(&tool.input_schema)
                    }
                }))
            })
            .collect::<Result<Vec<_>, OpenRouterAdapterError>>()?,
        false,
    ))
}

fn reject_message_metadata(
    message: &ModelMessage,
    index: usize,
) -> Result<(), OpenRouterAdapterError> {
    if message.reasoning_content.is_some() || !message.tool_calls.is_empty() {
        return Err(OpenRouterAdapterError::UnsupportedMessage { index });
    }
    Ok(())
}

fn text_content(message: &ModelMessage, index: usize) -> Result<String, OpenRouterAdapterError> {
    let mut result = String::new();
    for part in &message.content {
        match part {
            ContentPart::Text(text) => result.push_str(text),
            ContentPart::Image { .. } | ContentPart::Video { .. } => {
                return Err(OpenRouterAdapterError::MultimodalNotQualified);
            }
            ContentPart::ToolResult { .. } => {
                return Err(OpenRouterAdapterError::UnsupportedMessage { index });
            }
        }
    }
    Ok(result)
}

const fn role_name(role: ModelRole) -> &'static str {
    match role {
        ModelRole::System => "system",
        ModelRole::User => "user",
        ModelRole::Assistant => "assistant",
        ModelRole::Tool => "tool",
    }
}

fn price_per_million(nano_usd_per_token: u64) -> Result<Value, OpenRouterAdapterError> {
    let whole = nano_usd_per_token / 1_000;
    let fraction = nano_usd_per_token % 1_000;
    let text = if fraction == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{fraction:03}")
            .trim_end_matches('0')
            .to_owned()
    };
    text.parse::<Number>()
        .map(Value::Number)
        .map_err(|_| OpenRouterAdapterError::InvalidProfile("price ceiling overflow"))
}

fn validate_wire_field(name: &'static str, value: &str) -> Result<(), OpenRouterAdapterError> {
    if value.is_empty()
        || value.len() > MAX_MODEL_FIELD_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(OpenRouterAdapterError::InvalidProfile(name));
    }
    Ok(())
}

fn validate_http_response(
    profile: &OpenRouterProfile,
    response: &OpenRouterHttpResponse,
) -> Result<(), OpenRouterAdapterError> {
    if response.header_bytes > profile.transport_limits.max_header_bytes
        || u64::try_from(response.body.len()).unwrap_or(u64::MAX)
            > profile.transport_limits.max_response_bytes
    {
        return Err(OpenRouterAdapterError::ResponseTooLarge);
    }
    let media_type = response
        .content_type
        .as_deref()
        .ok_or(OpenRouterAdapterError::MissingContentType)?
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media_type != "application/json" {
        return Err(OpenRouterAdapterError::UnsupportedContentType(media_type));
    }
    if let Some(length) = response.content_length.as_deref() {
        let length = length
            .parse::<u64>()
            .map_err(|_| OpenRouterAdapterError::InvalidContentLength)?;
        if length != u64::try_from(response.body.len()).unwrap_or(u64::MAX) {
            return Err(OpenRouterAdapterError::ContentLengthMismatch);
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct WireCompletion {
    id: String,
    model: String,
    provider: String,
    choices: Vec<WireChoice>,
    usage: WireUsage,
}

#[derive(Debug, Deserialize)]
struct WireChoice {
    index: u32,
    finish_reason: String,
    message: WireMessage,
}

#[derive(Debug, Deserialize)]
struct WireMessage {
    role: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    reasoning: Option<String>,
    #[serde(default)]
    tool_calls: Vec<WireToolCall>,
}

#[derive(Debug, Deserialize)]
struct WireToolCall {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    function: WireFunction,
}

#[derive(Debug, Deserialize)]
struct WireFunction {
    name: String,
    arguments: String,
}

#[derive(Debug, Deserialize)]
struct WireUsage {
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
    cost: Value,
    #[serde(default)]
    is_byok: Option<bool>,
    #[serde(default)]
    prompt_tokens_details: Option<WirePromptDetails>,
    #[serde(default)]
    completion_tokens_details: Option<WireCompletionDetails>,
    #[serde(default)]
    cost_details: Option<WireCostDetails>,
}

#[derive(Debug, Deserialize)]
struct WirePromptDetails {
    #[serde(default)]
    cached_tokens: u64,
}

#[derive(Debug, Deserialize)]
struct WireCompletionDetails {
    #[serde(default)]
    reasoning_tokens: u64,
}

#[derive(Debug, Deserialize)]
struct WireCostDetails {
    #[serde(default)]
    upstream_inference_cost: Option<Value>,
}

struct ParsedResponse {
    generation_id: String,
    returned_model: String,
    upstream_provider: String,
    content: String,
    reasoning: Option<String>,
    tool_calls: Vec<ToolCallProposal>,
    incomplete_tool_calls: Vec<IncompleteToolCall>,
    finish_reason: FinishReason,
    usage: OpenRouterUsageEvidence,
}

struct ParsedMessage {
    content: String,
    reasoning: Option<String>,
    tool_calls: Vec<ToolCallProposal>,
    incomplete_tool_calls: Vec<IncompleteToolCall>,
    finish_reason: FinishReason,
}

fn parse_response(
    profile: &OpenRouterProfile,
    request: &ModelRequest,
    validators: &HashMap<String, ToolSchemaValidator>,
    tool_names: &ProviderToolNames,
    body: &[u8],
) -> Result<ParsedResponse, OpenRouterAdapterError> {
    let wire: WireCompletion = serde_json::from_slice(body)?;
    let choice = validate_completion_identity(profile, &wire)?;
    let message = parse_message(profile, request, validators, tool_names, choice)?;
    let usage = parse_usage(request, &wire.usage)?;
    Ok(ParsedResponse {
        generation_id: wire.id,
        returned_model: wire.model,
        upstream_provider: wire.provider,
        content: message.content,
        reasoning: message.reasoning,
        tool_calls: message.tool_calls,
        incomplete_tool_calls: message.incomplete_tool_calls,
        finish_reason: message.finish_reason,
        usage,
    })
}

fn validate_completion_identity<'a>(
    profile: &OpenRouterProfile,
    wire: &'a WireCompletion,
) -> Result<&'a WireChoice, OpenRouterAdapterError> {
    validate_wire_field("generation id", &wire.id)?;
    if !profile.accepted_response_models.contains(&wire.model) {
        return Err(OpenRouterAdapterError::ResponseModelMismatch {
            observed: wire.model.clone(),
        });
    }
    if wire.provider != profile.upstream_provider {
        return Err(OpenRouterAdapterError::ProviderMismatch {
            expected: profile.upstream_provider.clone(),
            observed: wire.provider.clone(),
        });
    }
    let [choice] = wire.choices.as_slice() else {
        return Err(OpenRouterAdapterError::ChoiceCount(wire.choices.len()));
    };
    if choice.index != 0 {
        return Err(OpenRouterAdapterError::UnexpectedChoiceIndex(choice.index));
    }
    if choice.message.role != "assistant" {
        return Err(OpenRouterAdapterError::UnexpectedResponseRole(
            choice.message.role.clone(),
        ));
    }
    Ok(choice)
}

fn parse_message(
    profile: &OpenRouterProfile,
    request: &ModelRequest,
    validators: &HashMap<String, ToolSchemaValidator>,
    tool_names: &ProviderToolNames,
    choice: &WireChoice,
) -> Result<ParsedMessage, OpenRouterAdapterError> {
    let content = choice.message.content.clone().unwrap_or_default();
    if content.len() > profile.max_output_bytes {
        return Err(OpenRouterAdapterError::OutputTooLarge);
    }
    let reasoning = choice
        .message
        .reasoning
        .clone()
        .filter(|value| !value.is_empty());
    if reasoning
        .as_ref()
        .is_some_and(|value| value.len() > profile.max_reasoning_bytes)
    {
        return Err(OpenRouterAdapterError::ReasoningTooLarge);
    }
    let finish_reason = match choice.finish_reason.as_str() {
        "stop" => FinishReason::Stop,
        "tool_calls" => FinishReason::ToolCalls,
        "length" => FinishReason::OutputLimit,
        other => {
            return Err(OpenRouterAdapterError::UnsupportedFinishReason(
                other.to_owned(),
            ));
        }
    };
    let (tool_calls, incomplete_tool_calls) = parse_tool_calls(
        profile,
        validators,
        tool_names,
        &choice.message.tool_calls,
        finish_reason,
    )?;
    validate_finish_tools(finish_reason, &tool_calls)?;
    if let Some(constraint) = &request.output_constraint {
        let value: Value = serde_json::from_str(&content)?;
        ToolSchemaValidator::compile(&constraint.json_schema, profile.tool_schema_limits)
            .map_err(OpenRouterAdapterError::InvalidOutputSchema)?
            .validate(&value)
            .map_err(OpenRouterAdapterError::InvalidStructuredOutput)?;
    }
    Ok(ParsedMessage {
        content,
        reasoning,
        tool_calls,
        incomplete_tool_calls,
        finish_reason,
    })
}

fn parse_usage(
    request: &ModelRequest,
    usage: &WireUsage,
) -> Result<OpenRouterUsageEvidence, OpenRouterAdapterError> {
    let expected_total = usage
        .prompt_tokens
        .checked_add(usage.completion_tokens)
        .ok_or(OpenRouterAdapterError::UsageOverflow)?;
    if usage.total_tokens != expected_total
        || usage.completion_tokens > u64::from(request.max_output_tokens)
        || usage.total_tokens > u64::from(request.context_budget_tokens)
    {
        return Err(OpenRouterAdapterError::UsageExceedsBudget);
    }
    let cost_nano_usd = parse_nano_usd(&usage.cost)?;
    let upstream_cost_nano_usd = usage
        .cost_details
        .as_ref()
        .and_then(|details| details.upstream_inference_cost.as_ref())
        .map(parse_nano_usd)
        .transpose()?;
    Ok(OpenRouterUsageEvidence {
        input_tokens: usage.prompt_tokens,
        output_tokens: usage.completion_tokens,
        reasoning_tokens: usage
            .completion_tokens_details
            .as_ref()
            .map_or(0, |details| details.reasoning_tokens),
        cached_input_tokens: usage
            .prompt_tokens_details
            .as_ref()
            .map_or(0, |details| details.cached_tokens),
        cost_nano_usd,
        upstream_cost_nano_usd,
        byok: usage.is_byok,
    })
}

fn parse_tool_calls(
    profile: &OpenRouterProfile,
    validators: &HashMap<String, ToolSchemaValidator>,
    tool_names: &ProviderToolNames,
    calls: &[WireToolCall],
    finish_reason: FinishReason,
) -> Result<(Vec<ToolCallProposal>, Vec<IncompleteToolCall>), OpenRouterAdapterError> {
    if calls.len() > profile.max_tool_calls {
        return Err(OpenRouterAdapterError::TooManyToolCalls);
    }
    if finish_reason == FinishReason::OutputLimit && calls.len() == 1 {
        let call = &calls[0];
        let canonical_name = validate_generated_tool_header(validators, tool_names, call)?;
        return match serde_json::from_str::<Value>(&call.function.arguments) {
            Ok(_) => Ok((Vec::new(), Vec::new())),
            Err(source) if source.is_eof() && !call.function.arguments.is_empty() => Ok((
                Vec::new(),
                vec![IncompleteToolCall {
                    call_id: MessageId::new(),
                    name: canonical_name.to_owned(),
                    arguments_sha256: Sha256Digest::hash(call.function.arguments.as_bytes()),
                    arguments_bytes: u64::try_from(call.function.arguments.len())
                        .unwrap_or(u64::MAX),
                    arguments: call.function.arguments.clone(),
                }],
            )),
            Err(source) if source.is_eof() => Ok((Vec::new(), Vec::new())),
            Err(source) => Err(OpenRouterAdapterError::InvalidGeneratedArguments(source)),
        };
    }
    let mut result = Vec::with_capacity(calls.len());
    let mut provider_ids = HashSet::with_capacity(calls.len());
    for call in calls {
        let canonical_name = validate_generated_tool_header(validators, tool_names, call)?;
        if !provider_ids.insert(call.id.as_str()) {
            return Err(OpenRouterAdapterError::DuplicateProviderCallId);
        }
        let arguments: Value = serde_json::from_str(&call.function.arguments)
            .map_err(OpenRouterAdapterError::InvalidGeneratedArguments)?;
        validators
            .get(canonical_name)
            .ok_or_else(|| OpenRouterAdapterError::UndeclaredTool(canonical_name.to_owned()))?
            .validate(&arguments)
            .map_err(OpenRouterAdapterError::InvalidGeneratedToolArguments)?;
        result.push(ToolCallProposal {
            call_id: MessageId::new(),
            name: canonical_name.to_owned(),
            arguments,
        });
    }
    Ok((result, Vec::new()))
}

fn validate_generated_tool_header<'a>(
    validators: &HashMap<String, ToolSchemaValidator>,
    tool_names: &'a ProviderToolNames,
    call: &WireToolCall,
) -> Result<&'a str, OpenRouterAdapterError> {
    if call.id.is_empty()
        || call.id.len() > MAX_ID_BYTES
        || call.kind != "function"
        || call.function.name.is_empty()
        || call.function.name.len() > 128
    {
        return Err(OpenRouterAdapterError::InvalidGeneratedToolCall);
    }
    let canonical_name = tool_names.canonical_name(&call.function.name)?;
    if !validators.contains_key(canonical_name) {
        return Err(OpenRouterAdapterError::UndeclaredTool(
            canonical_name.to_owned(),
        ));
    }
    Ok(canonical_name)
}

fn validate_finish_tools(
    finish_reason: FinishReason,
    tool_calls: &[ToolCallProposal],
) -> Result<(), OpenRouterAdapterError> {
    match finish_reason {
        FinishReason::ToolCalls if tool_calls.is_empty() => {
            Err(OpenRouterAdapterError::FinishToolMismatch)
        }
        FinishReason::Stop | FinishReason::OutputLimit if !tool_calls.is_empty() => {
            Err(OpenRouterAdapterError::FinishToolMismatch)
        }
        _ => Ok(()),
    }
}

fn parse_nano_usd(value: &Value) -> Result<u64, OpenRouterAdapterError> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        _ => return Err(OpenRouterAdapterError::InvalidCost),
    };
    parse_scaled_decimal(&text, 9).ok_or(OpenRouterAdapterError::InvalidCost)
}

fn parse_scaled_decimal(text: &str, scale: u32) -> Option<u64> {
    if text.is_empty() || text.starts_with('-') || text.starts_with('+') {
        return None;
    }
    let (mantissa, exponent) =
        text.split_once(['e', 'E'])
            .map_or((text, 0_i32), |(mantissa, exponent)| {
                exponent
                    .parse::<i32>()
                    .ok()
                    .map_or(("", i32::MIN), |value| (mantissa, value))
            });
    if mantissa.is_empty() || !(-18..=18).contains(&exponent) {
        return None;
    }
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let digits = format!("{whole}{fraction}").parse::<u128>().ok()?;
    let fraction_len = i32::try_from(fraction.len()).ok()?;
    let target_exponent = exponent + i32::try_from(scale).ok()? - fraction_len;
    let scaled = if target_exponent >= 0 {
        digits.checked_mul(10_u128.checked_pow(u32::try_from(target_exponent).ok()?)?)?
    } else {
        let divisor = 10_u128.checked_pow(target_exponent.unsigned_abs())?;
        if digits % divisor != 0 {
            return None;
        }
        digits / divisor
    };
    u64::try_from(scaled).ok()
}

fn current_time_ms() -> Result<i64, OpenRouterAdapterError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| OpenRouterAdapterError::Clock)?;
    i64::try_from(duration.as_millis()).map_err(|_| OpenRouterAdapterError::Clock)
}

#[derive(Debug, Error)]
pub enum OpenRouterAdapterError {
    #[error("hosted model profile is invalid: {0}")]
    InvalidProfile(&'static str),
    #[error("OpenRouter catalog attestation is invalid")]
    InvalidCatalogAttestation,
    #[error("OpenRouter {catalog} catalog is {bytes} bytes; maximum is {maximum_bytes}")]
    CatalogTooLarge {
        catalog: &'static str,
        bytes: usize,
        maximum_bytes: usize,
    },
    #[error("OpenRouter catalog model does not match the requested exact model")]
    CatalogModelMismatch,
    #[error("OpenRouter catalog returned {0} matching provider endpoints instead of one")]
    CatalogEndpointCount(usize),
    #[error("OpenRouter endpoint parameters are inconsistent with its model catalog")]
    CatalogParameterMismatch,
    #[error("OpenRouter catalog price is not an exact nonnegative decimal")]
    InvalidCatalogPrice,
    #[error("hosted profile contradicts its exact catalog attestation")]
    CatalogProfileMismatch,
    #[error("OpenRouter catalog attestation is stale")]
    StaleCatalogAttestation,
    #[error("hosted model identity does not match the qualified remote profile")]
    UnsafeIdentity,
    #[error("a non-ZDR profile cannot admit private content")]
    NonZdrPrivateContent,
    #[error("model request session does not match the authorized hosted session")]
    SessionMismatch,
    #[error("public/synthetic request body {request_sha256} was not preauthorized")]
    PublicRequestNotAuthorized { request_sha256: Sha256Digest },
    #[error("model request was cancelled before credential resolution")]
    CancelledBeforeCredentialResolution,
    #[error("hosted campaign budget is exhausted")]
    CampaignBudgetExhausted,
    #[error("hosted request body exceeds its configured bound")]
    RequestTooLarge,
    #[error(
        "hosted request returned HTTP {status} with bounded body {body_bytes} bytes and sha256 {body_sha256}"
    )]
    HttpStatus {
        status: u16,
        body_bytes: usize,
        body_sha256: Sha256Digest,
    },
    #[error(
        "hosted request outcome and accounting are unknown for {request_id} ({request_sha256}): {diagnostic}"
    )]
    OutcomeUnknown {
        request_id: MessageId,
        request_sha256: Sha256Digest,
        diagnostic: String,
    },
    #[error("hosted model transport failed before dispatch: {0}")]
    Transport(#[source] OpenRouterTransportError),
    #[error("response exceeds its configured bound")]
    ResponseTooLarge,
    #[error("response omitted content-type")]
    MissingContentType,
    #[error("response content type is unsupported: {0}")]
    UnsupportedContentType(String),
    #[error("response content length is invalid")]
    InvalidContentLength,
    #[error("response content length disagrees with the bounded body")]
    ContentLengthMismatch,
    #[error("request has no messages")]
    EmptyMessages,
    #[error("request token budget is invalid")]
    InvalidTokenBudget,
    #[error("requested reasoning effort is not qualified by this profile")]
    UnsupportedReasoningEffort,
    #[error("requested reasoning token budget is not qualified by this profile")]
    UnsupportedReasoningBudget,
    #[error("requested reasoning token budget exceeds output tokens")]
    InvalidReasoningTokenBudget,
    #[error("tools are not qualified by this profile")]
    ToolsNotQualified,
    #[error("structured output is not qualified by this profile")]
    StructuredOutputNotQualified,
    #[error("structured output and tools cannot be requested together")]
    OutputConstraintWithTools,
    #[error("too many tool definitions")]
    TooManyToolDefinitions,
    #[error("too many tool calls in one assistant message")]
    TooManyToolCalls,
    #[error("tool definition is invalid: {0}")]
    InvalidToolDefinition(String),
    #[error("tool is declared more than once: {0}")]
    DuplicateTool(String),
    #[error("provider-safe tool names collide between {first} and {second}")]
    ToolNameAliasCollision { first: String, second: String },
    #[error("tool schema is invalid: {0}")]
    InvalidToolSchema(#[source] ToolSchemaError),
    #[error("output schema is invalid: {0}")]
    InvalidOutputSchema(#[source] ToolSchemaError),
    #[error("tool-call constraint is invalid: {0}")]
    InvalidToolCallConstraint(String),
    #[error("tool-call constraint arguments are invalid: {0}")]
    InvalidToolArguments(#[source] ToolSchemaError),
    #[error("too many historical tool names")]
    TooManyHistoricalToolNames,
    #[error("historical tool name is invalid: {0}")]
    InvalidHistoricalToolName(String),
    #[error("historical tool name is absent from history: {0}")]
    HistoricalToolNameAbsent(String),
    #[error("historical tool name is duplicated: {0}")]
    DuplicateHistoricalToolName(String),
    #[error("message {index} is unsupported")]
    UnsupportedMessage { index: usize },
    #[error("multimodal content is not qualified by this adapter")]
    MultimodalNotQualified,
    #[error("assistant history references undeclared tool {0}")]
    UndeclaredTool(String),
    #[error("assistant history repeats call id {0}")]
    DuplicateCallId(MessageId),
    #[error("tool result references unknown call id {0}")]
    UnknownToolResult(MessageId),
    #[error("assistant history omitted result for call id {0}")]
    MissingToolResult(MessageId),
    #[error("response model is not accepted: {observed}")]
    ResponseModelMismatch { observed: String },
    #[error("response provider mismatch: expected {expected}, observed {observed}")]
    ProviderMismatch { expected: String, observed: String },
    #[error("response returned {0} choices instead of exactly one")]
    ChoiceCount(usize),
    #[error("response choice index is unsupported: {0}")]
    UnexpectedChoiceIndex(u32),
    #[error("response role is unsupported: {0}")]
    UnexpectedResponseRole(String),
    #[error("assistant output exceeds its configured bound")]
    OutputTooLarge,
    #[error("assistant reasoning exceeds its configured bound")]
    ReasoningTooLarge,
    #[error("response finish reason is unsupported: {0}")]
    UnsupportedFinishReason(String),
    #[error("generated tool call header is invalid")]
    InvalidGeneratedToolCall,
    #[error("provider repeated a tool-call id")]
    DuplicateProviderCallId,
    #[error("generated tool arguments are not valid JSON: {0}")]
    InvalidGeneratedArguments(#[source] serde_json::Error),
    #[error("generated tool arguments fail their declared schema: {0}")]
    InvalidGeneratedToolArguments(#[source] ToolSchemaError),
    #[error("finish reason and tool-call set disagree")]
    FinishToolMismatch,
    #[error("structured output fails its declared schema: {0}")]
    InvalidStructuredOutput(#[source] ToolSchemaError),
    #[error("token or cost accounting overflowed")]
    UsageOverflow,
    #[error("response token usage exceeds the admitted request budget")]
    UsageExceedsBudget,
    #[error("response cost is not an exact nonnegative decimal")]
    InvalidCost,
    #[error("request cost {observed_nano_usd} nano-USD exceeds maximum {maximum_nano_usd}")]
    RequestCostExceeded {
        observed_nano_usd: u64,
        maximum_nano_usd: u64,
    },
    #[error("campaign cost {observed_nano_usd} nano-USD exceeds maximum {maximum_nano_usd}")]
    CampaignCostExceeded {
        observed_nano_usd: u64,
        maximum_nano_usd: u64,
    },
    #[error("system clock cannot provide a bounded Unix timestamp")]
    Clock,
    #[error("model identity is invalid: {0}")]
    Identity(#[from] ModelIdentityError),
    #[error("sampling parameters are invalid: {0}")]
    Sampling(#[from] SamplingParametersError),
    #[error("vault credential resolution failed: {0}")]
    Vault(#[from] VaultError),
    #[error("hosted JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
}
