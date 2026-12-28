//! Foreground inference over the existing complete native tool composition.
//! Managers stay open for the callback's whole worker lifetime. No alternate
//! tool executor, project copy, completion verifier or task deadline is added.
use crate::{
    cumulative_context::PersistentMemoryBinding,
    inference_runtime::CumulativeInferenceRuntime,
    native_chat_dispatch::WorkerControl,
    native_model_session::{NativeExactRequestTokenCounter, NativeModelSession},
    native_runtime_profile::{NativeRuntimeProfileRequest, RetainedNativeRuntimeManifest},
    native_runtime_runner::{NativeRuntimeRunError, with_native_runtime},
    platform::{
        CumulativeCredentialVaultOpening, CumulativeDirectoryToolControl,
        CumulativeLocalAgentSessionPolicy, CumulativeLocalAgentSessionStepReceipt,
        CumulativePlatform, CumulativePlatformError, CumulativeResearchRuntime,
    },
    runtime_catalog::CumulativeToolRuntimeSession,
};
use local_ai_browser::PlaywrightProcessEngine;
use local_ai_core::{EventId, Sha256Digest};
use local_ai_memory::{WorkerLane, WorkerLeaseRenewal, WorkerLeaseStatus};
use local_ai_tools::{
    SystemResolver, UreqDownloadTransport, source_discovery::SourceDiscoveryBinding,
};

/// Bind the existing shared cache-layout selection before constructing the
/// native model session. Keep all model-specific template switches unchanged.
/// This uses the same retained default document as compact presentation, with
/// explicit selected behavior overrides; it invents no per-model defaults.
pub fn bind_retained_cache_layout(
    profile: &mut local_ai_model::LlamaCppServerProfile,
    behavior_raw: &[u8],
) -> Result<(), CumulativePlatformError> {
    for (name, value) in retained_cache_layout(behavior_raw)? {
        profile.chat_template_boolean_options.insert(name, value);
    }
    Ok(())
}

fn retained_cache_layout(
    behavior_raw: &[u8],
) -> Result<std::collections::BTreeMap<String, bool>, CumulativePlatformError> {
    let accepted: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../config/prompt-cache/stable-history-v1.json"
    ))?;
    let selected: serde_json::Value = serde_json::from_slice(behavior_raw)?;
    let mut layout = std::collections::BTreeMap::new();
    for document in [&accepted, &selected] {
        if let Some(value) = document.get("layout") {
            let object = value
                .as_object()
                .ok_or(CumulativePlatformError::InvalidModelTurn)?;
            for (name, value) in object {
                layout.insert(
                    name.clone(),
                    value
                        .as_bool()
                        .ok_or(CumulativePlatformError::InvalidModelTurn)?,
                );
            }
        }
    }
    Ok(layout)
}

type Tools<'a, 'state> = CumulativeToolRuntimeSession<
    'a,
    'state,
    SystemResolver,
    UreqDownloadTransport,
    PlaywrightProcessEngine,
    CumulativeResearchRuntime,
>;

/// A borrowed live composition. Native owner/peer intake uses `control()` at a
/// settled boundary, then calls `step()` for the exact next cumulative turn.
/// The callback owns the chat loop and waits; returning does not declare success.
pub struct NativeForeground<'call, 'runtime, 'toolstate, 'controlstate> {
    runtime: &'call mut Tools<'runtime, 'toolstate>,
    control: &'call mut CumulativeDirectoryToolControl<'controlstate>,
    model: &'call mut CumulativeInferenceRuntime,
    counter: &'call NativeExactRequestTokenCounter,
    readiness: Sha256Digest,
    compactor_readiness: Sha256Digest,
    signal: &'call WorkerControl,
}
impl<'call, 'runtime, 'toolstate, 'controlstate>
    NativeForeground<'call, 'runtime, 'toolstate, 'controlstate>
{
    pub fn control(&mut self) -> &mut CumulativeDirectoryToolControl<'controlstate> {
        self.control
    }
    pub fn cancelled(&self) -> bool {
        self.signal.cancelled()
    }
    /// Retained identity of the main-model compactor attached before tool work.
    /// This proves selection, not that compaction was due or succeeded.
    pub fn main_compactor_readiness(&self) -> Sha256Digest { self.compactor_readiness }
    /// Refresh only the existing resource episode. Core still verifies owner,
    /// generation, expiry and hard deadline. A stale episode needs the normal
    /// retained reconciliation route; this never creates/replays a task.
    pub fn renew_worker(&mut self, now: i64) -> Result<(), CumulativePlatformError> {
        let checkpoint = self
            .control
            .current_worker_checkpoint(WorkerLane::Background)?;
        let head = checkpoint.lease_head;
        if head.status != WorkerLeaseStatus::Active
            || now < head.last_heartbeat_at_ms
            || now >= head.expires_at_ms
        {
            return Err(CumulativePlatformError::ChangedToolWorkbenchBinding);
        }
        // Existing accepted 30-minute resource episode, never a task cutoff.
        let expires = now
            .saturating_add(30 * 60 * 1000)
            .min(head.hard_deadline_at_ms);
        if expires > head.expires_at_ms {
            self.control.renew_worker_lease(&WorkerLeaseRenewal {
                event_id: EventId::new(),
                lease_id: head.lease_id,
                worker_id: head.worker_id,
                task_id: head.task_id,
                lane: head.lane,
                generation: head.generation,
                expected_transition_count: head.transition_count,
                occurred_at_ms: now,
                expires_at_ms: expires,
            })?;
        }
        Ok(())
    }
    /// Settle an exact retained completion or orphaned attachment before replacing
    /// its resource episode. This never dispatches a fresh model request or
    /// renews/reassigns the old lease; the existing exact recovery checks own
    /// reconciliation of any prepared tool effects.
    pub(crate) fn recover_completed_pending_turn(
        &mut self,
    ) -> Result<Option<CumulativeLocalAgentSessionStepReceipt>, CumulativePlatformError> {
        if self.signal.cancelled() {
            return Ok(None);
        }
        let mut clock = crate::native_activity::observed_now_ms;
        if !self.control.pending_local_inference_is_completed()? {
            #[cfg(any(windows, all(target_os="linux",feature="native-attached-inference")))]
            return self.control.settle_orphaned_pending_attached_step(
                self.runtime,self.model,&mut clock);
            #[cfg(all(target_os="linux",not(feature="native-attached-inference")))]
            return Ok(None);
        }
        let signal = self.signal.clone();
        self.control.replay_completed_pending_local_step(
            self.runtime, self.model, self.readiness, self.counter,
            &mut clock, &mut || signal.cancelled(), false,
        )
    }
    /// None means the owner requested stop before dispatch; no model failure or
    /// completion is fabricated for an inference that never started.
    pub fn step(
        &mut self,
        policy: &CumulativeLocalAgentSessionPolicy,
    ) -> Result<Option<CumulativeLocalAgentSessionStepReceipt>, CumulativePlatformError> {
        if self.signal.cancelled() {
            return Ok(None);
        }
        if policy.model_identity != self.model.profile().identity
            || policy.context_window_tokens != self.model.profile().context_size
        {
            return Err(CumulativePlatformError::InvalidModelTurn);
        }
        self.renew_worker(crate::native_activity::observed_now_ms())?;
        let mut clock = crate::native_activity::observed_now_ms;
        let signal = self.signal.clone();
        self.control
            .run_local_agent_session_step(
                self.runtime,
                policy,
                self.model,
                self.readiness,
                self.counter,
                &mut clock,
                &mut || signal.cancelled(),
            )
            .map(Some)
    }
}

/// The same full tool/runtime entry used by native qualification. Only attached
/// builds expose this desktop entry; the original Linux resident API is kept.
#[allow(clippy::too_many_arguments)]
pub fn with_native_foreground<O>(
    platform: &mut CumulativePlatform,
    manifest: &RetainedNativeRuntimeManifest,
    request: NativeRuntimeProfileRequest<'_>,
    memory: PersistentMemoryBinding<'_>,
    sources: SourceDiscoveryBinding,
    vault: CumulativeCredentialVaultOpening,
    model: &mut NativeModelSession,
    signal: &WorkerControl,
    operation: impl FnOnce(&mut NativeForeground<'_, '_, '_, '_>) -> Result<O, CumulativePlatformError>,
) -> Result<O, NativeRuntimeRunError> {
    let binding = signal.snapshot().binding;
    if binding.host_id != request.context.host_id()
        || binding.agent_id != request.context.agent_id()
        || binding.conversation_id != request.context.conversation_id()
        || request.model_session_id
            != local_ai_core::SessionId::from_uuid(binding.conversation_id.as_uuid())
        || !request.context.uses_owned_chat_core()
        || !std::sync::Arc::ptr_eq(&model.cancellation(), &signal.cancellation())
    {
        return Err(CumulativePlatformError::ChangedToolWorkbenchBinding.into());
    }
    let readiness = model.binding().readiness_evidence_sha256;
    let retained = platform
        .evidence()
        .verify(model.configuration_evidence_sha256())?;
    let configuration: serde_json::Value = serde_json::from_slice(
        &platform
            .evidence()
            .read_verified(retained.sha256, retained.bytes, 16 * 1024 * 1024)?,
    )
    .map_err(CumulativePlatformError::from)?;
    if configuration["schema"] != "local-ai.native-model-session.v1"
        || configuration["selected_profile"]
            != serde_json::to_value(request.selected_profile)
                .map_err(CumulativePlatformError::from)?
        || configuration["behavior_profile"]
            != serde_json::to_value(request.behavior_profile)
                .map_err(CumulativePlatformError::from)?
        || configuration["attachment"]
            != serde_json::to_value(model.binding()).map_err(CumulativePlatformError::from)?
    {
        return Err(CumulativePlatformError::ChangedToolWorkbenchBinding.into());
    }
    let settings = &configuration["explicit_settings"];
    let projection = &settings["projection"];
    let chat_root = request.context.paths().root().canonicalize()?;
    let selected_path =
        |value: &serde_json::Value| -> Result<std::path::PathBuf, NativeRuntimeRunError> {
            let path = value
                .as_str()
                .ok_or(CumulativePlatformError::ChangedToolWorkbenchBinding)?;
            let path = std::path::Path::new(path).canonicalize()?;
            if !path.starts_with(&chat_root) {
                return Err(CumulativePlatformError::ChangedToolWorkbenchBinding.into());
            }
            Ok(path)
        };
    // Native foreground always binds the accepted per-chat wire projection.
    // A fresh model must not silently lose cache layout or use another chat's
    // stream/evidence roots. OS/inference locality grants no exception.
    if projection["conversation_id"]
        != serde_json::to_value(binding.conversation_id).map_err(CumulativePlatformError::from)?
    {
        return Err(CumulativePlatformError::ChangedToolWorkbenchBinding.into());
    }
    selected_path(&projection["state_root"])?;
    if selected_path(&projection["model_stream_journal"])?
        != selected_path(&settings["stream_journal"]["path"])?
    {
        return Err(CumulativePlatformError::ChangedToolWorkbenchBinding.into());
    }
    if model.binding().identity.multimodal_enabled {
        let root = settings["image_evidence_root"]
            .as_str()
            .ok_or(CumulativePlatformError::ChangedToolWorkbenchBinding)?;
        if std::path::Path::new(root).canonicalize()?
            != platform.evidence().root().canonicalize()?
        {
            return Err(CumulativePlatformError::ChangedToolWorkbenchBinding.into());
        }
    }
    let behavior = platform
        .evidence()
        .verify(request.behavior_profile.manifest_sha256)?;
    let expected_layout = retained_cache_layout(&platform.evidence().read_verified(
        behavior.sha256,
        behavior.bytes,
        16 * 1024 * 1024,
    )?)?;
    model.with_runtime(|adapter, counter| {
        if expected_layout.iter().any(|(name, value)| {
            adapter.profile().chat_template_boolean_options.get(name) != Some(value)
        }) {
            return Err(
                crate::native_runtime_profile::NativeRuntimeProfileError::Binding(
                    "native model cache template layout differs from retained selection",
                )
                .into(),
            );
        }
        // Full native foreground uses the accepted main-model rolling path,
        // not the legacy byte/message-count CPU advisory fallback. Attach the
        // already admitted model before any tool step can start maintenance.
        // Existing APIs preserve its connector, cache policies and serialized
        // scheduling; they never launch a second model or own its process.
        let compactor_readiness = platform.enable_main_resident_compactor(adapter.profile().clone(), adapter, readiness)?;
        platform.enable_rolling_context_compaction()?;
        with_native_runtime(
            platform,
            manifest,
            request,
            memory,
            sources,
            vault,
            |runtime, control| {
                let mut foreground = NativeForeground {
                    runtime,
                    control,
                    model: adapter,
                    counter,
                    readiness,
                    compactor_readiness,
                    signal,
                };
                operation(&mut foreground)
            },
        )
    })
}
