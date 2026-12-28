use crate::{
    LaunchSpec, LlamaCppAdapterError, LlamaCppServerAdapter, LlamaCppServerProfile,
    LlamaCppShutdownReceipt, LlamaCppSupervisor, LlamaCppSupervisorError, LlamaCppSupervisorLimits,
    LlamaCppTelemetry, RuntimeLogSnapshot, RuntimeMappedObjectsSnapshot, UnixSseClient,
    UnixSseClientConfig, UnixSseError,
};
use local_ai_core::{
    ModelAdapter, ModelRequest, ModelRequestPreflight, ModelResponse, Sha256Digest,
};
use serde::Serialize;
use std::path::PathBuf;
use thiserror::Error;

/// Evidence retained when an inference session cannot prove that its slot was
/// released and the owned runtime is consequently taken out of service.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LlamaCppQuarantineReceipt {
    pub inference_error: String,
    pub cleanup_error: String,
    pub stdout: LlamaCppRuntimeLogReceipt,
    pub stderr: LlamaCppRuntimeLogReceipt,
    pub shutdown: LlamaCppShutdownReceipt,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LlamaCppRuntimeLogReceipt {
    pub retained_sha256: Sha256Digest,
    pub retained_bytes: usize,
    pub total_bytes: u64,
    pub truncated: bool,
}

impl LlamaCppRuntimeLogReceipt {
    fn from_snapshot(snapshot: &RuntimeLogSnapshot) -> Self {
        Self {
            retained_sha256: Sha256Digest::hash(&snapshot.bytes),
            retained_bytes: snapshot.bytes.len(),
            total_bytes: snapshot.total_bytes,
            truncated: snapshot.truncated,
        }
    }
}

/// One exact resident llama.cpp runtime, its transport adapter, and its owned
/// process lifecycle.
///
/// A failed session-cleanup proof is fail-closed: the runtime is stopped and
/// reaped, the failed request is never replayed, and [`Self::restart`] must be
/// called explicitly before another inference can be admitted.
pub struct LlamaCppResidentRuntime {
    launch: LaunchSpec,
    profile: LlamaCppServerProfile,
    supervisor_limits: LlamaCppSupervisorLimits,
    supervisor: Option<LlamaCppSupervisor>,
    adapter: Option<LlamaCppServerAdapter>,
    last_quarantine: Option<LlamaCppQuarantineReceipt>,
    last_quarantine_stdout: Option<RuntimeLogSnapshot>,
    last_quarantine_stderr: Option<RuntimeLogSnapshot>,
    stream_journal: Option<(PathBuf, u64)>,
    image_evidence_root: Option<PathBuf>,
    exact_token_cache: Option<crate::LlamaCppExactTokenCache>,
    stable_platform_prefix: bool,
    recover_historical_tool_proposals: bool,
    recover_owner_tool_proposals: bool,
    pin_fitted_context: bool,
}

impl LlamaCppResidentRuntime {
    /// Validate the adapter profile, launch one owned runtime, and wait for its
    /// exact readiness response.
    ///
    /// # Errors
    ///
    /// Returns an error when the profile is invalid or the supervised runtime
    /// cannot reach readiness within its bounded startup policy.
    pub fn spawn(
        launch: LaunchSpec,
        profile: LlamaCppServerProfile,
        supervisor_limits: LlamaCppSupervisorLimits,
    ) -> Result<Self, LlamaCppResidentError> {
        let adapter = LlamaCppServerAdapter::new(profile.clone())?;
        let supervisor = LlamaCppSupervisor::spawn_with_model_readiness(
            &launch, &profile.socket_path, supervisor_limits,
            (profile.wire_protocol == crate::LlamaCppWireProtocol::VllmOpenAiV1)
                .then_some(profile.model_alias.as_str()))?;
        Ok(Self {
            launch,
            profile,
            supervisor_limits,
            supervisor: Some(supervisor),
            adapter: Some(adapter),
            last_quarantine: None,
            last_quarantine_stdout: None,
            last_quarantine_stderr: None,
            stream_journal: None,
            image_evidence_root: None,
            exact_token_cache: None,
            stable_platform_prefix: false,
            recover_historical_tool_proposals: false,
            recover_owner_tool_proposals: false,
            pin_fitted_context: false,
        })
    }

    /// Start an opted-in vLLM profile and bind its reported context before any
    /// inference. The supplied context size is the configured upper bound.
    pub fn spawn_with_vllm_context_fit(
        launch: LaunchSpec,
        profile: LlamaCppServerProfile,
        limits: LlamaCppSupervisorLimits,
    ) -> Result<Self, LlamaCppResidentError> {
        let mut runtime = Self::spawn(launch, profile, limits)?;
        let context = runtime.supervisor.as_ref()
            .and_then(LlamaCppSupervisor::ready_model_context)
            .filter(|&length| length > 0 && length <= runtime.profile.context_size)
            .ok_or(LlamaCppResidentError::UnexpectedFittedContext)?;
        runtime.profile.context_size = context;
        runtime.adapter = Some(LlamaCppServerAdapter::new(runtime.profile.clone())?);
        runtime.pin_fitted_context = true;
        Ok(runtime)
    }

    /// Bind the allocator's actual single-slot context before admitting requests.
    pub fn spawn_with_llama_context_fit(
        launch: LaunchSpec,
        profile: LlamaCppServerProfile,
        limits: LlamaCppSupervisorLimits,
    ) -> Result<Self, LlamaCppResidentError> {
        if profile.wire_protocol != crate::LlamaCppWireProtocol::LlamaCpp {
            return Err(LlamaCppResidentError::UnexpectedFittedContext);
        }
        let mut runtime = Self::spawn(launch, profile, limits)?;
        runtime.profile.context_size = Self::native_context_size(&runtime.profile)
            .filter(|capacity| *capacity <= runtime.profile.context_size)
            .ok_or(LlamaCppResidentError::UnexpectedFittedContext)?;
        runtime.adapter = Some(LlamaCppServerAdapter::new(runtime.profile.clone())?);
        runtime.pin_fitted_context = true;
        Ok(runtime)
    }

    fn native_context_size(profile: &LlamaCppServerProfile) -> Option<u32> {
        let client = UnixSseClient::new(UnixSseClientConfig {
            socket_path: profile.socket_path.clone(),
            request_timeout: profile.control_timeout,
            poll_interval: profile.poll_interval,
            limits: profile.transport_limits,
        }).ok()?;
        let response = client.get_json("/slots", &mut || false).ok()?;
        if response.status_code != 200 {
            return None;
        }
        let [slot] = response.body.as_array()?.as_slice() else { return None; };
        let capacity = u32::try_from(slot["n_ctx"].as_u64()?).ok()?;
        (capacity > 0).then_some(capacity)
    }

    #[must_use]
    pub const fn context_size(&self) -> u32 {
        self.profile.context_size
    }

    #[must_use]
    pub const fn is_admitting_inference(&self) -> bool {
        self.supervisor.is_some() && self.adapter.is_some()
    }

    pub fn preserve_parent_context(
        &mut self, cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<crate::LlamaCppParentContextSnapshot>, LlamaCppResidentError> {
        self.adapter.as_mut().ok_or(LlamaCppResidentError::NotRunning)?
            .preserve_parent_context(cancelled).map_err(LlamaCppResidentError::Adapter)
    }

    pub fn restore_parent_context(
        &mut self, snapshot: crate::LlamaCppParentContextSnapshot,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<serde_json::Value, LlamaCppResidentError> {
        self.adapter.as_mut().ok_or(LlamaCppResidentError::NotRunning)?
            .restore_parent_context(snapshot, cancelled).map_err(LlamaCppResidentError::Adapter)
    }

    /// Explicitly replay a verified settled context when its native KV was lost.
    pub fn preflight_replayed_context_summary(
        &mut self, request: &ModelRequest, parent: &ModelRequest, response: &ModelResponse,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelRequestPreflight, LlamaCppResidentError> {
        if !self.supervisor.as_mut().ok_or(LlamaCppResidentError::NotRunning)?.is_running()? {
            return Err(LlamaCppResidentError::NotRunning);
        }
        self.adapter.as_ref().ok_or(LlamaCppResidentError::NotRunning)?
            .preflight_replayed_context_summary(request, parent, response, cancelled)
            .map_err(LlamaCppResidentError::Adapter)
    }

    pub fn infer_replayed_context_summary(
        &mut self, request: &ModelRequest, parent: &ModelRequest, response: &ModelResponse,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, LlamaCppResidentError> {
        self.infer_with_mode(request, cancelled, true, Some((parent, response)))
    }

    /// Connect this resident and its token counter to the same bounded count cache.
    pub fn enable_exact_token_cache(&mut self, cache: crate::LlamaCppExactTokenCache) {
        if let Some(adapter) = self.adapter.as_mut() {
            adapter.enable_exact_token_cache(cache.clone());
        }
        self.exact_token_cache = Some(cache);
    }

    /// Apply an operator-only replay diagnostic to the current adapter.
    /// This override does not survive a resident restart.
    pub fn set_diagnostic_prompt_cache(&mut self, enabled: Option<bool>) {
        if let Some(adapter) = self.adapter.as_mut() {
            adapter.set_diagnostic_prompt_cache(enabled);
        }
    }

    /// Preserve the selected platform prefix layout across explicit restarts.
    pub fn enable_stable_platform_prefix(&mut self) {
        self.stable_platform_prefix = true;
        if let Some(adapter) = self.adapter.as_mut() {
            adapter.enable_stable_platform_prefix();
        }
    }

    /// Preserve owner dynamic-catalog recovery across explicit restarts.
    pub fn enable_historical_tool_recovery(&mut self) {
        self.recover_historical_tool_proposals = true;
        if let Some(adapter) = self.adapter.as_mut() {
            adapter.enable_historical_tool_recovery();
        }
    }

    /// Keep unknown owner proposals recoverable without granting execution
    /// authority. Preserve this explicit mode across resident restarts.
    pub fn enable_owner_tool_proposal_recovery(&mut self) {
        self.recover_owner_tool_proposals = true;
        self.enable_historical_tool_recovery();
        if let Some(adapter) = self.adapter.as_mut() {
            adapter.enable_owner_tool_proposal_recovery();
        }
    }

    #[must_use]
    pub const fn last_quarantine(&self) -> Option<&LlamaCppQuarantineReceipt> {
        self.last_quarantine.as_ref()
    }

    #[must_use]
    pub const fn last_quarantine_stdout(&self) -> Option<&RuntimeLogSnapshot> {
        self.last_quarantine_stdout.as_ref()
    }

    #[must_use]
    pub const fn last_quarantine_stderr(&self) -> Option<&RuntimeLogSnapshot> {
        self.last_quarantine_stderr.as_ref()
    }

    #[must_use]
    pub fn last_telemetry(&self) -> Option<&LlamaCppTelemetry> {
        self.adapter
            .as_ref()
            .and_then(LlamaCppServerAdapter::last_telemetry)
    }

    #[must_use]
    pub fn working_telemetry(&self, request_id: local_ai_core::MessageId) -> Option<&LlamaCppTelemetry> {
        self.adapter.as_ref().and_then(|adapter| adapter.working_telemetry(request_id))
    }


    /// Attach the current run's image evidence to the vision-enabled runtime.
    ///
    /// # Errors
    /// Returns an error for a stopped/text-only runtime or an unsafe store.
    pub fn enable_image_input(&mut self, root: PathBuf) -> Result<(), LlamaCppResidentError> {
        self.adapter
            .as_mut()
            .ok_or(LlamaCppResidentError::NotRunning)?
            .enable_image_input(root.clone())?;
        self.image_evidence_root = Some(root);
        Ok(())
    }

    #[must_use]
    pub fn process_id(&self) -> Option<u32> {
        self.supervisor.as_ref().map(LlamaCppSupervisor::process_id)
    }

    #[must_use]
    pub fn startup_stale_socket_removed(&self) -> Option<bool> {
        self.supervisor
            .as_ref()
            .map(LlamaCppSupervisor::startup_stale_socket_removed)
    }

    #[must_use]
    pub fn stdout_snapshot(&self) -> Option<RuntimeLogSnapshot> {
        self.supervisor
            .as_ref()
            .map(LlamaCppSupervisor::stdout_snapshot)
    }

    #[must_use]
    pub fn stderr_snapshot(&self) -> Option<RuntimeLogSnapshot> {
        self.supervisor
            .as_ref()
            .map(LlamaCppSupervisor::stderr_snapshot)
    }

    /// Capture the exact file-backed objects mapped by the live runtime after
    /// its current workload and before shutdown.
    ///
    /// # Errors
    ///
    /// Returns an error when no runtime is active or its bounded mapping
    /// evidence cannot be read and hash-bound.
    pub fn mapped_objects_snapshot(
        &self,
    ) -> Result<RuntimeMappedObjectsSnapshot, LlamaCppResidentError> {
        self.supervisor
            .as_ref()
            .ok_or(LlamaCppResidentError::NotRunning)?
            .mapped_objects_snapshot()
            .map_err(LlamaCppResidentError::Supervisor)
    }

    /// Attach a passive run-owned stream journal to the resident adapter.
    /// The same journal configuration is restored after an explicit runtime
    /// restart; it does not change requests or generation controls.
    ///
    /// # Errors
    ///
    /// Returns an error when the runtime is stopped or the journal target
    /// cannot be opened safely.
    pub fn enable_stream_journal(
        &mut self,
        path: PathBuf,
        maximum_bytes: u64,
    ) -> Result<(), LlamaCppResidentError> {
        self.adapter
            .as_mut()
            .ok_or(LlamaCppResidentError::NotRunning)?
            .enable_stream_journal(path.clone(), maximum_bytes)?;
        self.stream_journal = Some((path, maximum_bytes));
        Ok(())
    }

    /// Stop and reap the currently owned process without starting a
    /// replacement. This operation is idempotent at the resident-runtime
    /// boundary.
    #[must_use]
    pub fn stop(&mut self) -> Option<LlamaCppShutdownReceipt> {
        self.adapter.take();
        self.supervisor
            .take()
            .map(|mut supervisor| supervisor.stop_with_receipt())
    }

    /// Explicitly stop any current process, launch the same pinned runtime, and
    /// construct a fresh transport adapter. No inference request is replayed.
    ///
    /// # Errors
    ///
    /// Returns an error when profile validation or supervised startup fails.
    pub fn restart(&mut self) -> Result<(), LlamaCppResidentError> {
        let mut adapter = LlamaCppServerAdapter::new(self.profile.clone())?;
        if self.recover_owner_tool_proposals {
            adapter.enable_owner_tool_proposal_recovery();
        }
        if self.recover_historical_tool_proposals {
            adapter.enable_historical_tool_recovery();
        }
        if self.stable_platform_prefix {
            adapter.enable_stable_platform_prefix();
        }
        if let Some(cache) = &self.exact_token_cache {
            cache.clear();
            adapter.enable_exact_token_cache(cache.clone());
        }
        if let Some(root) = &self.image_evidence_root {
            adapter.enable_image_input(root.clone())?;
        }
        if let Some((path, maximum_bytes)) = &self.stream_journal {
            adapter.enable_stream_journal(path.clone(), *maximum_bytes)?;
        }
        let _ = self.stop();
        let supervisor = LlamaCppSupervisor::spawn_with_model_readiness(
            &self.launch,
            &self.profile.socket_path,
            self.supervisor_limits,
            (self.profile.wire_protocol == crate::LlamaCppWireProtocol::VllmOpenAiV1)
                .then_some(self.profile.model_alias.as_str()),
        )?;
        if self.pin_fitted_context {
            let capacity = match self.profile.wire_protocol {
                crate::LlamaCppWireProtocol::LlamaCpp => Self::native_context_size(&self.profile),
                _ => supervisor.ready_model_context(),
            };
            if capacity != Some(self.profile.context_size) {
                return Err(LlamaCppResidentError::UnexpectedFittedContext);
            }
        }
        self.supervisor = Some(supervisor);
        self.adapter = Some(adapter);
        Ok(())
    }

    fn quarantine(
        &mut self,
        inference_error: String,
        cleanup_error: String,
    ) -> LlamaCppQuarantineReceipt {
        self.adapter.take();
        let mut supervisor = self
            .supervisor
            .take()
            .expect("an admitted adapter always has its owned supervisor");
        let shutdown = supervisor.stop_with_receipt();
        let stdout = supervisor.stdout_snapshot();
        let stderr = supervisor.stderr_snapshot();
        let receipt = LlamaCppQuarantineReceipt {
            inference_error,
            cleanup_error,
            stdout: LlamaCppRuntimeLogReceipt::from_snapshot(&stdout),
            stderr: LlamaCppRuntimeLogReceipt::from_snapshot(&stderr),
            shutdown,
        };
        self.last_quarantine_stdout = Some(stdout);
        self.last_quarantine_stderr = Some(stderr);
        self.last_quarantine = Some(receipt.clone());
        receipt
    }
}

impl ModelAdapter for LlamaCppResidentRuntime {
    type Error = LlamaCppResidentError;

    fn identity(&self) -> &local_ai_core::ModelIdentity {
        &self.profile.identity
    }

    fn preflight(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        if self.supervisor.is_none() || self.adapter.is_none() {
            return Err(LlamaCppResidentError::NotRunning);
        }
        let is_running = self
            .supervisor
            .as_mut()
            .expect("presence checked")
            .is_running()?;
        if !is_running {
            let receipt = self.quarantine(
                "owned runtime exited before request preflight".to_owned(),
                "no inference was submitted".to_owned(),
            );
            return Err(LlamaCppResidentError::Quarantined(Box::new(receipt)));
        }
        self.adapter
            .as_mut()
            .expect("presence checked")
            .preflight(request, cancelled)
            .map_err(LlamaCppResidentError::Adapter)
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.infer_with_mode(request, cancelled, false, None)
    }

    fn preflight_context_summary(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        if self.supervisor.is_none() || self.adapter.is_none() {
            return Err(LlamaCppResidentError::NotRunning);
        }
        if !self
            .supervisor
            .as_mut()
            .expect("presence checked")
            .is_running()?
        {
            return Err(LlamaCppResidentError::NotRunning);
        }
        self.adapter
            .as_mut()
            .expect("presence checked")
            .preflight_context_summary(request, cancelled)
            .map_err(LlamaCppResidentError::Adapter)
    }

    fn infer_context_summary(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.infer_with_mode(request, cancelled, true, None)
    }
}

impl LlamaCppResidentRuntime {
    fn infer_with_mode(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
        summary: bool,
        replay: Option<(&ModelRequest, &ModelResponse)>,
    ) -> Result<ModelResponse, LlamaCppResidentError> {
        if self.supervisor.is_none() || self.adapter.is_none() {
            return Err(LlamaCppResidentError::NotRunning);
        }
        let is_running = self
            .supervisor
            .as_mut()
            .expect("presence checked")
            .is_running()?;
        if !is_running {
            let receipt = self.quarantine(
                "owned runtime exited before request admission".to_owned(),
                "no inference was submitted".to_owned(),
            );
            return Err(LlamaCppResidentError::Quarantined(Box::new(receipt)));
        }

        let adapter = self.adapter.as_mut().expect("presence checked");
        let result = if let Some((parent, response)) = replay {
            adapter.infer_replayed_context_summary(request, parent, response, cancelled)
        } else if summary {
            adapter.infer_context_summary(request, cancelled)
        } else {
            adapter.infer(request, cancelled)
        };
        match result {
            Err(LlamaCppAdapterError::SessionCleanup { inference, cleanup }) => {
                let receipt = self.quarantine(inference, cleanup);
                Err(LlamaCppResidentError::Quarantined(Box::new(receipt)))
            }
            Err(LlamaCppAdapterError::Transport(error))
                if !matches!(error, UnixSseError::Cancelled)
                    && !tool_format_stream_error(&error) =>
            {
                // A clean slot deletion proves that no generation remains live,
                // but it does not prove that the resident transport is healthy.
                // Stop the exact owned runtime so a remote caller can replace the
                // tunnel/resident and open a new durable turn without replaying
                // the ambiguous request.
                let receipt = self.quarantine(
                    error.to_string(),
                    "session cleanup completed; transport integrity requires runtime replacement"
                        .to_owned(),
                );
                Err(LlamaCppResidentError::Quarantined(Box::new(receipt)))
            }
            Err(error) => Err(LlamaCppResidentError::Adapter(error)),
            Ok(response) => Ok(response),
        }
    }
}

#[derive(Debug, Error)]
pub enum LlamaCppResidentError {
    #[error(transparent)]
    Supervisor(#[from] LlamaCppSupervisorError),
    #[error(transparent)]
    Adapter(#[from] LlamaCppAdapterError),
    #[error("vLLM did not report the expected fitted context capacity")]
    UnexpectedFittedContext,
    #[error("resident llama.cpp runtime is stopped and requires an explicit restart")]
    NotRunning,
    #[error("resident llama.cpp runtime was quarantined after inference cleanup failed: {0:?}")]
    Quarantined(Box<LlamaCppQuarantineReceipt>),
}

fn tool_format_stream_error(error: &UnixSseError) -> bool {
    matches!(error, UnixSseError::StreamError { diagnostic_code: Some(code), .. }
        if code == "peg_native_format")
}

impl LlamaCppResidentError {
    /// A server-declared tool-format rejection after successful slot cleanup.
    /// No partial response is admitted, and the resident remains reusable.
    pub fn is_tool_format_rejection(&self) -> bool {
        match self {
            Self::Adapter(LlamaCppAdapterError::Transport(error)) => tool_format_stream_error(error),
            Self::Adapter(LlamaCppAdapterError::ProviderStreamError(error)) =>
                error.contains("does not match the expected peg-native format"),
            _ => false,
        }
    }
}
