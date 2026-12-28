//! Desktop attachment to an already supervised WSL/pod model connector.
//! No remote process is spawned, stopped or reported as a native child.
use crate::{
    LlamaCppAdapterError, LlamaCppExactTokenCache, LlamaCppParentContextSnapshot,
    LlamaCppServerAdapter, LlamaCppServerProfile, LlamaCppTelemetry, UnixSseError,
};
use local_ai_core::{
    MessageId, ModelAdapter, ModelIdentity, ModelRequest, ModelRequestPreflight, ModelResponse,
    Sha256Digest,
};
use local_ai_store::{EvidenceError, EvidenceStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{net::SocketAddr, path::PathBuf};

/// Controller-retained observation from the selected inference host. The raw
/// readiness and runtime diagnostics remain content-addressed evidence.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LlamaCppAttachedBinding {
    pub version: u32,
    pub identity: ModelIdentity,
    pub context_size: u32,
    pub system_fingerprint: String,
    pub runtime_generation: String,
    pub readiness_evidence_sha256: Sha256Digest,
    pub runtime_evidence_sha256: Sha256Digest,
    /// Inference-host PID only when observed there; never a desktop-native PID.
    pub inference_host_process_id: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LlamaCppAttachedFailure {
    pub request_id: MessageId,
    pub runtime_generation: String,
    pub inference_error: String,
    pub cleanup_error: String,
    pub remote_process_stopped: bool,
    pub original_request_replayed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LlamaCppAttachedDetachReceipt {
    pub schema: &'static str,
    pub binding: LlamaCppAttachedBinding,
    pub connector_address: SocketAddr,
    pub desktop_adapter_detached: bool,
    pub remote_process_stopped: bool,
    pub remote_slot_cleanup_requested: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum LlamaCppAttachedError {
    #[error(transparent)]
    Adapter(#[from] LlamaCppAdapterError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error("attached model runtime evidence does not match the selected profile")]
    Binding,
    #[error("desktop model adapter is explicitly detached")]
    NotRunning,
    #[error("attached inference cleanup is uncertain: {0:?}")]
    CleanupUncertain(Box<LlamaCppAttachedFailure>),
}

impl LlamaCppAttachedError {
    pub fn is_tool_format_rejection(&self) -> bool {
        match self {
            Self::Adapter(LlamaCppAdapterError::Transport(error)) => tool_format_error(error),
            Self::Adapter(LlamaCppAdapterError::ProviderStreamError(error)) => {
                error.contains("does not match the expected peg-native format")
            }
            _ => false,
        }
    }
}

fn tool_format_error(error: &UnixSseError) -> bool {
    matches!(error, UnixSseError::StreamError { diagnostic_code: Some(code), .. }
        if code == "peg_native_format")
}

type Result<T> = std::result::Result<T, LlamaCppAttachedError>;

pub struct LlamaCppAttachedRuntime {
    profile: LlamaCppServerProfile,
    address: SocketAddr,
    binding: LlamaCppAttachedBinding,
    runtime_evidence: Value,
    adapter: Option<LlamaCppServerAdapter>,
    last_failure: Option<LlamaCppAttachedFailure>,
    stable_platform_prefix: bool,
    historical_tool_recovery: bool,
    owner_tool_recovery: bool,
    exact_token_cache: Option<LlamaCppExactTokenCache>,
    image_evidence_root: Option<PathBuf>,
    diagnostic_prompt_cache: Option<bool>,
    stream_journal: Option<(PathBuf, u64)>,
    projection_runtime: Option<crate::LlamaCppProjectionRuntime>,
    turn_metadata: Option<crate::LlamaCppTurnMetadata>,
}

impl LlamaCppAttachedRuntime {
    /// Attach without launching inference or supervising a foreign process.
    /// The controller must retain real readiness/runtime observations first.
    pub fn attach(
        profile: LlamaCppServerProfile,
        address: SocketAddr,
        evidence: &EvidenceStore,
        binding: LlamaCppAttachedBinding,
    ) -> Result<Self> {
        if binding.version != 1
            || binding.identity != profile.identity
            || binding.context_size != profile.context_size
            || binding.system_fingerprint != profile.expected_system_fingerprint
            || binding.runtime_generation.is_empty()
            || binding.runtime_generation.len() > 1024
            || binding.inference_host_process_id == Some(0)
        {
            return Err(LlamaCppAttachedError::Binding);
        }
        evidence.verify(binding.readiness_evidence_sha256)?;
        let runtime_receipt = evidence.verify(binding.runtime_evidence_sha256)?;
        let bytes = evidence.read_verified(
            binding.runtime_evidence_sha256,
            runtime_receipt.bytes,
            32 * 1024 * 1024,
        )?;
        let runtime_evidence =
            serde_json::from_slice(&bytes).map_err(|_| LlamaCppAttachedError::Binding)?;
        let adapter = LlamaCppServerAdapter::new_on_connector(profile.clone(), address)?;
        Ok(Self {
            profile,
            address,
            binding,
            runtime_evidence,
            adapter: Some(adapter),
            last_failure: None,
            stable_platform_prefix: false,
            historical_tool_recovery: false,
            owner_tool_recovery: false,
            exact_token_cache: None,
            image_evidence_root: None,
            diagnostic_prompt_cache: None,
            stream_journal: None,
            projection_runtime: None,
            turn_metadata: None,
        })
    }

    pub fn profile(&self) -> &LlamaCppServerProfile {
        &self.profile
    }
    pub fn binding(&self) -> &LlamaCppAttachedBinding {
        &self.binding
    }
    pub fn connector_address(&self) -> SocketAddr {
        self.address
    }
    pub fn context_size(&self) -> u32 {
        self.profile.context_size
    }
    /// Admission here means the local adapter is attached, not an asserted
    /// foreign process-liveness observation. Transport checks remain real IO.
    pub fn is_admitting_inference(&self) -> bool {
        self.adapter.is_some()
    }
    /// Observed inference-host identity, never interpreted as a local process.
    pub fn process_id(&self) -> Option<u32> {
        self.binding.inference_host_process_id
    }
    pub fn last_failure(&self) -> Option<&LlamaCppAttachedFailure> {
        self.last_failure.as_ref()
    }

    /// Return the exact retained host diagnostic document, including its source
    /// digest and generation. This is not a new/live native mapping snapshot.
    pub fn mapped_objects_snapshot(&self) -> Result<Value> {
        Ok(
            serde_json::json!({"schema":"local-ai.attached-runtime-diagnostics.v1",
            "runtime_generation":self.binding.runtime_generation,
            "source_evidence_sha256":self.binding.runtime_evidence_sha256,
            "observation":self.runtime_evidence, "live_snapshot":false,
            "owns_runtime_process":false}),
        )
    }

    /// A separate serialized maintenance client uses this exact connector and
    /// a caller-selected profile; inference identity/runtime/context must match.
    /// It has no process ownership or independent scheduler/worker allocation.
    pub fn fork_adapter(&self, profile: LlamaCppServerProfile) -> Result<LlamaCppServerAdapter> {
        if profile.identity != self.profile.identity
            || profile.context_size != self.profile.context_size
            || profile.expected_system_fingerprint != self.profile.expected_system_fingerprint
            || profile.socket_path != self.profile.socket_path
            || profile.bearer_token_file != self.profile.bearer_token_file
            || profile.wire_protocol != self.profile.wire_protocol
        {
            return Err(LlamaCppAttachedError::Binding);
        }
        let mut adapter = LlamaCppServerAdapter::new_on_connector(profile, self.address)?;
        if self.stable_platform_prefix {
            adapter.enable_stable_platform_prefix();
        }
        if self.historical_tool_recovery {
            adapter.enable_historical_tool_recovery();
        }
        if self.owner_tool_recovery {
            adapter.enable_owner_tool_proposal_recovery();
        }
        if let Some(cache) = &self.exact_token_cache {
            adapter.enable_exact_token_cache(cache.clone());
        }
        if let Some(root) = &self.image_evidence_root {
            adapter.enable_image_input(root.clone())?;
        }
        if let Some((path, maximum_bytes)) = &self.stream_journal {
            adapter.enable_stream_journal(path.clone(), *maximum_bytes)?;
        }
        if let Some(runtime) = &self.projection_runtime {
            adapter.bind_live_cache_projection(runtime.clone())?;
        }
        if let Some(turn) = &self.turn_metadata {
            adapter.bind_turn_metadata(turn.clone())?;
        }
        adapter.set_diagnostic_prompt_cache(self.diagnostic_prompt_cache);
        Ok(adapter)
    }

    fn adapter(&mut self) -> Result<&mut LlamaCppServerAdapter> {
        self.adapter
            .as_mut()
            .ok_or(LlamaCppAttachedError::NotRunning)
    }
    pub fn enable_exact_token_cache(&mut self, cache: LlamaCppExactTokenCache) {
        if let Some(adapter) = &mut self.adapter {
            adapter.enable_exact_token_cache(cache.clone());
        }
        self.exact_token_cache = Some(cache);
    }
    pub fn enable_stable_platform_prefix(&mut self) {
        if let Some(adapter) = &mut self.adapter {
            adapter.enable_stable_platform_prefix();
        }
        self.stable_platform_prefix = true;
    }
    pub fn enable_historical_tool_recovery(&mut self) {
        if let Some(adapter) = &mut self.adapter {
            adapter.enable_historical_tool_recovery();
        }
        self.historical_tool_recovery = true;
    }
    pub fn enable_owner_tool_proposal_recovery(&mut self) {
        if let Some(adapter) = &mut self.adapter {
            adapter.enable_owner_tool_proposal_recovery();
        }
        self.owner_tool_recovery = true;
    }
    pub fn set_diagnostic_prompt_cache(&mut self, enabled: Option<bool>) {
        if let Some(adapter) = &mut self.adapter {
            adapter.set_diagnostic_prompt_cache(enabled);
        }
        self.diagnostic_prompt_cache = enabled;
    }
    pub fn enable_image_input(&mut self, root: PathBuf) -> Result<()> {
        self.adapter()?.enable_image_input(root.clone())?;
        self.image_evidence_root = Some(root);
        Ok(())
    }
    pub fn enable_stream_journal(&mut self, path: PathBuf, maximum_bytes: u64) -> Result<()> {
        self.adapter()?.enable_stream_journal(path.clone(), maximum_bytes)?;
        self.stream_journal = Some((path, maximum_bytes));
        Ok(())
    }
    /// Keep the exact selected projection binding on maintenance clients.
    pub fn bind_live_cache_projection(&mut self, runtime: crate::LlamaCppProjectionRuntime) -> Result<()> {
        self.adapter()?.bind_live_cache_projection(runtime.clone())?;
        self.projection_runtime = Some(runtime);
        Ok(())
    }
    pub fn bind_turn_metadata(&mut self, turn: crate::LlamaCppTurnMetadata) -> Result<()> {
        self.adapter()?.bind_turn_metadata(turn.clone())?;
        self.turn_metadata = Some(turn);
        Ok(())
    }
    pub fn last_telemetry(&self) -> Option<&LlamaCppTelemetry> {
        self.adapter
            .as_ref()
            .and_then(LlamaCppServerAdapter::last_telemetry)
    }
    pub fn working_telemetry(&self, request: MessageId) -> Option<&LlamaCppTelemetry> {
        self.adapter
            .as_ref()
            .and_then(|adapter| adapter.working_telemetry(request))
    }
    pub fn preserve_parent_context(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<LlamaCppParentContextSnapshot>> {
        Ok(self.adapter()?.preserve_parent_context(cancelled)?)
    }
    pub fn restore_parent_context(
        &mut self,
        snapshot: LlamaCppParentContextSnapshot,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value> {
        Ok(self
            .adapter()?
            .restore_parent_context(snapshot, cancelled)?)
    }
    pub fn preflight_replayed_context_summary(
        &mut self,
        request: &ModelRequest,
        parent: &ModelRequest,
        response: &ModelResponse,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelRequestPreflight> {
        Ok(self
            .adapter()?
            .preflight_replayed_context_summary(request, parent, response, cancelled)?)
    }
    pub fn infer_replayed_context_summary(
        &mut self,
        request: &ModelRequest,
        parent: &ModelRequest,
        response: &ModelResponse,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse> {
        let result = self
            .adapter()?
            .infer_replayed_context_summary(request, parent, response, cancelled);
        self.record_result(request.request_id, result)
    }

    /// Detach this desktop client only. No remote kill, slot deletion or cleanup
    /// success is invented. Pending inference remains with normal reconciliation.
    pub fn detach(&mut self) -> Option<LlamaCppAttachedDetachReceipt> {
        self.adapter.take().map(|_| LlamaCppAttachedDetachReceipt {
            schema: "local-ai.attached-runtime-detach.v1",
            binding: self.binding.clone(),
            connector_address: self.address,
            desktop_adapter_detached: true,
            remote_process_stopped: false,
            remote_slot_cleanup_requested: false,
        })
    }
    pub fn stop(&mut self) -> Option<LlamaCppAttachedDetachReceipt> {
        self.detach()
    }

    fn record_result(
        &mut self,
        request_id: MessageId,
        result: std::result::Result<ModelResponse, LlamaCppAdapterError>,
    ) -> Result<ModelResponse> {
        match result {
            Err(LlamaCppAdapterError::SessionCleanup { inference, cleanup }) => {
                let failure = LlamaCppAttachedFailure {
                    request_id,
                    runtime_generation: self.binding.runtime_generation.clone(),
                    inference_error: inference,
                    cleanup_error: cleanup,
                    remote_process_stopped: false,
                    original_request_replayed: false,
                };
                self.last_failure = Some(failure.clone());
                // This observation never poisons unrelated successor work.
                Err(LlamaCppAttachedError::CleanupUncertain(Box::new(failure)))
            }
            Err(error) => Err(LlamaCppAttachedError::Adapter(error)),
            Ok(response) => Ok(response),
        }
    }
}

impl ModelAdapter for LlamaCppAttachedRuntime {
    type Error = LlamaCppAttachedError;
    fn identity(&self) -> &ModelIdentity {
        &self.profile.identity
    }
    fn preflight(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>> {
        Ok(self.adapter()?.preflight(request, cancelled)?)
    }
    fn infer(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse> {
        let result = self.adapter()?.infer(request, cancelled);
        self.record_result(request.request_id, result)
    }
    fn preflight_context_summary(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>> {
        Ok(self
            .adapter()?
            .preflight_context_summary(request, cancelled)?)
    }
    fn infer_context_summary(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse> {
        let result = self.adapter()?.infer_context_summary(request, cancelled);
        self.record_result(request.request_id, result)
    }
}
