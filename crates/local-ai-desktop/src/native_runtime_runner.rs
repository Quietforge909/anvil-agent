//! One reusable entry into the existing complete native tool composition.
//!
//! The manifest builds profiles; the cumulative platform owns all managers,
//! authority, recovery and action settlement. No replacement tool provider or
//! reduced catalog is created here. Model/vision invocation remains the existing
//! explicit local/attached model gateway, not an implicit constructor effect.
use crate::{
    cumulative_context::PersistentMemoryBinding,
    native_runtime_profile::{
        NativeRuntimeProfileError, NativeRuntimeProfileRequest, RetainedNativeRuntimeManifest,
    },
    platform::{
        CumulativeCredentialVaultOpening, CumulativeDirectoryToolControl, CumulativePlatform,
        CumulativePlatformError, CumulativeResearchRuntime,
    },
    runtime_catalog::CumulativeToolRuntimeSession,
};
use local_ai_browser::PlaywrightProcessEngine;
use local_ai_tools::{
    SystemResolver, UreqDownloadTransport, source_discovery::SourceDiscoveryBinding,
};

#[derive(Debug, thiserror::Error)]
pub enum NativeRuntimeRunError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Profile(#[from] NativeRuntimeProfileError),
    #[error(transparent)]
    Platform(#[from] CumulativePlatformError),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
}
/// Open the full retained runtime on the selected host/chat. The caller owns
/// the ordinary model step, cancellation and any explicit nested research
/// adapter. The exact CumulativeResearchRuntime type preserves the existing
/// launched-parent local/attached model session and nested research gateway.
pub fn with_native_runtime<O>(
    platform: &mut CumulativePlatform,
    manifest: &RetainedNativeRuntimeManifest,
    request: NativeRuntimeProfileRequest<'_>,
    memory: PersistentMemoryBinding<'_>,
    sources: SourceDiscoveryBinding,
    vault: CumulativeCredentialVaultOpening,
    operation: impl FnOnce(
        &mut CumulativeToolRuntimeSession<
            '_,
            '_,
            SystemResolver,
            UreqDownloadTransport,
            PlaywrightProcessEngine,
            CumulativeResearchRuntime,
        >,
        &mut CumulativeDirectoryToolControl<'_>,
    ) -> Result<O, CumulativePlatformError>,
) -> Result<O, NativeRuntimeRunError> {
    let _memory_availability = crate::persistent_memory_binding::enter(memory);
    let _communication = request.context.communication().map(|binding|binding.enter());
    let profiles = manifest.build(
        NativeRuntimeProfileRequest {
            context: request.context,
            owner_access: request.owner_access,
            model_session_id: request.model_session_id,
            selected_profile: request.selected_profile,
            behavior_profile: request.behavior_profile,
            assembled_at_ms: request.assembled_at_ms,
            project_observed_at: request.project_observed_at,
        },
        platform.evidence(),
    )?;
    let context = request
        .context
        .clone()
        .with_tool_presentation(profiles.tool_presentation.clone());
    #[cfg(windows)]
    let context = context.with_scoped_runtime_evidence(profiles.scoped_runtime_evidence_sha256);
    #[cfg(windows)]
    let context = if profiles.tools.process_immediate.mode == local_ai_tools::process::WindowsAccessMode::Limited {
        let binding = crate::native_scoped_runtime::NativeScopedRuntimeBinding::retain(
            platform, &context, profiles.scoped_runtime_evidence_sha256,
        )?;
        context.with_scoped_runtime(binding)
    } else { context.without_scoped_runtime() };
    let _presentation_scope = profiles.tool_presentation.enter();
    let research = platform.assemble_research_runtime_scoped(
        profiles.research,
        #[cfg(windows)] context.scoped_runtime().cloned(),
    )?.with_document_references(crate::persistent_memory_binding::document_references(memory));
    Ok(platform.with_desktop_tool_runtime(
        profiles.tools,
        &context,
        memory,
        sources,
        vault,
        &research,
        operation,
    )?)
}
