//! Local model runtime transports and adapters.
//!
//! Server rendering and connector transport run natively on Windows and Linux.
//! Resident process supervision remains on the explicitly selected inference
//! host; native desktop execution does not move model weights or launch a model.

pub mod deepseek_v4;
mod deepseek_v4_request;
mod openrouter;

#[cfg(unix)]
mod deepseek_v4_colibri;

mod llama_cpp_server;

#[cfg(unix)]
mod llama_cpp_resident;

#[cfg(unix)]
mod llama_cpp_supervisor;

mod unix_sse;

mod protocol;

#[cfg(unix)]
mod process;

#[cfg(unix)]
pub use deepseek_v4_colibri::{
    COLIBRI_DEEPSEEK_V4_BINARY_BYTES, COLIBRI_DEEPSEEK_V4_BINARY_SHA256, COLIBRI_RUNTIME,
    COLIBRI_RUNTIME_REVISION, DEEPSEEK_V4_MODEL, DEEPSEEK_V4_MODEL_REVISION,
    DeepSeekV4ColibriAdapter, DeepSeekV4ColibriConfig, DeepSeekV4ColibriError,
    DeepSeekV4ColibriLaunchProfile, DeepSeekV4Inference, DeepSeekV4LaunchError,
};
pub use deepseek_v4_request::{
    DeepSeekRequestError, DeepSeekV4RenderConfig, ParsedDeepSeekV4Response,
    RenderedDeepSeekV4Request, parse_deepseek_v4_response, render_deepseek_v4_request,
};
#[cfg(unix)]
pub use llama_cpp_resident::{
    LlamaCppQuarantineReceipt, LlamaCppResidentError, LlamaCppResidentRuntime,
    LlamaCppRuntimeLogReceipt,
};
pub use llama_cpp_server::{
    LlamaCppAdapterError, LlamaCppExactTokenCache, LlamaCppParentContextSnapshot, LlamaCppReasoningBudgetSupport,
    LlamaCppReasoningFormat, LlamaCppReasoningSupport, LlamaCppServerAdapter,
    LlamaCppProjectionRuntime, LlamaCppTurnMetadata, LlamaCppTurnKind, LlamaCppInitialMessage, LlamaCppTurnProtocol, LIVE_CACHE_PROJECTION_SOURCE,
    LlamaCppServerProfile, LlamaCppWireProtocol, LlamaCppTelemetry, LlamaCppTimings, LlamaCppToolChoice,
};
#[cfg(unix)]
pub use llama_cpp_supervisor::{
    LlamaCppLaunchChildShutdown, LlamaCppProcessGroupCleanup, LlamaCppShutdownReceipt,
    LlamaCppSocketCleanup, LlamaCppSupervisor, LlamaCppSupervisorError, LlamaCppSupervisorLimits,
    RuntimeLogSnapshot, RuntimeMappedObjectIdentity, RuntimeMappedObjectKind,
    RuntimeMappedObjectsSnapshot,
};
pub use local_ai_core::{ToolSchemaError, ToolSchemaLimits, ToolSchemaValidator};
pub use openrouter::{
    OPENROUTER_ADAPTER, OPENROUTER_API_URL, OPENROUTER_CREDENTIAL_FIELD, OPENROUTER_OPERATION,
    OPENROUTER_PROVIDER, OpenRouterAdapter, OpenRouterAdapterError, OpenRouterCatalogAttestation,
    OpenRouterCatalogReasoning, OpenRouterContentScope, OpenRouterDispatchAdmission,
    OpenRouterFailureDisposition, OpenRouterHttpResponse, OpenRouterPrivacyMode, OpenRouterProfile,
    OpenRouterReasoningProfile, OpenRouterTelemetry, OpenRouterTransport, OpenRouterTransportError,
    OpenRouterTransportLimits, OpenRouterUsageEvidence, UreqOpenRouterTransport,
    attest_openrouter_catalogs, openrouter_request_sha256, openrouter_routing_profile_evidence,
    openrouter_routing_profile_sha256, remote_weight_artifact_unknown_sha256,
};
#[cfg(unix)]
pub use process::{
    AdapterError, AdapterLimits, ColibriLaunchChildShutdown, ColibriProcess,
    ColibriProcessGroupCleanup, ColibriShutdownReceipt, GenerateOutcome, LaunchSpec,
    StderrSnapshot,
};
pub use protocol::{ColibriStats, ProtocolError, WireDecoder, WireFrame, WireLimits};
pub use unix_sse::{
    ConnectorSseClientConfig, InferenceConnectorEndpoint,
    SseStreamResponse, UnixEmptyResponse, UnixJsonResponse, UnixSseClient, UnixSseClientConfig,
    UnixSseError, UnixSseLimits,
};

mod llama_cpp_attached;
pub use llama_cpp_attached::{LlamaCppAttachedRuntime,LlamaCppAttachedBinding,LlamaCppAttachedError,LlamaCppAttachedFailure,LlamaCppAttachedDetachReceipt};

pub use llama_cpp_server::live_observation::LlamaCppLiveObservation;
