//! Pinned native inference recipe and exact reusable generation controls.
use crate::{
    execution_context::DesktopExecutionContext,
    native_model_session::{
        NativeModelAdapterSettings, NativeModelSessionRequest, NativeModelStreamJournal,
    },
    native_runtime_profile::{NativeSelectedProfile, NativeSupportingEvidence},
    owner_intent::DesktopOwnerIntent,
    platform::{
        CumulativeAgentReasoningProfile, CumulativeLocalAgentSessionPolicy,
        CumulativeLocalAgentStepPolicy,
    },
};
use local_ai_core::{
    ReasoningEffort, SamplingParameters, Sha256Digest,
    tool_presentation::{SchemaMode, ToolPresentationSettings},
};
use local_ai_memory::ContextItem;
use local_ai_model::{
    LlamaCppAttachedBinding, LlamaCppExactTokenCache, LlamaCppInitialMessage,
    LlamaCppProjectionRuntime, LlamaCppServerProfile, LlamaCppTurnKind, LlamaCppTurnMetadata,
    LlamaCppTurnProtocol,
};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};
const MAX_SOURCE: u64 = 16 * 1024 * 1024;
#[derive(Debug, thiserror::Error)]
pub enum NativeInferenceRecipeError {
    #[error("Native inference recipe does not match the explicit selected binding: {0}")]
    Binding(&'static str),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error(transparent)]
    Presentation(#[from] local_ai_core::tool_presentation::ToolPresentationError),
    #[error(transparent)]
    Context(#[from] crate::execution_context::DesktopExecutionContextError),
    #[error(transparent)]
    Platform(#[from] crate::platform::CumulativePlatformError),
}
type Result<T> = std::result::Result<T, NativeInferenceRecipeError>;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProjectionRecipe {
    pub python_executable: PathBuf,
    pub python_sha256: Sha256Digest,
    pub timeout_ms: u64,
    pub maximum_input_bytes: usize,
    pub maximum_output_bytes: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInferenceSwitches {
    pub stable_platform_prefix: bool,
    pub historical_tool_recovery: bool,
    pub owner_tool_recovery: bool,
    pub exact_token_cache_enabled: bool,
    pub image_input_enabled: bool,
    pub diagnostic_prompt_cache: Option<bool>,
    pub stream_maximum_bytes: u64,
    pub projection: NativeProjectionRecipe,
    // Routing is an explicit connector/slot selection; never infer from the host OS.
    pub protocol: LlamaCppTurnProtocol,
    pub llama_cpp_slot: Option<u32>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeGenerationTemplate {
    pub checklist_enabled: Option<bool>,
    pub reserved_output_tokens: u32,
    pub reasoning_effort: ReasoningEffort,
    pub reasoning_profile: CumulativeAgentReasoningProfile,
    pub max_reasoning_tokens: Option<u32>,
    pub planning_max_reasoning_tokens: Option<u32>,
    pub action_max_reasoning_tokens: Option<u32>,
    pub sampling: SamplingParameters,
    pub maximum_queue_wait_ms: u64,
    pub maximum_runtime_ms: u64,
    pub step: CumulativeLocalAgentStepPolicy,
}
pub struct NativeGenerationSessionInput {
    pub initial_continuation: String,
    pub initial_continuation_evidence_sha256: Sha256Digest,
    pub owner_iana_zone: String,
    pub session_started_at_ms: i64,
    pub previous_owner_interaction_at_ms: Option<i64>,
    pub additional_items: Vec<ContextItem>,
    pub required_tool_call: Option<local_ai_core::ToolCallConstraint>,
}
impl NativeGenerationTemplate {
    pub fn bind(
        &self,
        profile: &LlamaCppServerProfile,
        session: NativeGenerationSessionInput,
    ) -> Result<CumulativeLocalAgentSessionPolicy> {
        // A transient one-turn route must never be inherited by a different chat.
        if self.step.required_tool_call.is_some() {
            return Err(NativeInferenceRecipeError::Binding(
                "transient route in reusable generation template",
            ));
        }
        let mut step = self.step.clone();
        step.required_tool_call = session.required_tool_call;
        Ok(CumulativeLocalAgentSessionPolicy {
            checklist_enabled: self.checklist_enabled,
            initial_continuation: session.initial_continuation,
            initial_continuation_evidence_sha256: session.initial_continuation_evidence_sha256,
            owner_iana_zone: session.owner_iana_zone,
            session_started_at_ms: session.session_started_at_ms,
            previous_owner_interaction_at_ms: session.previous_owner_interaction_at_ms,
            context_window_tokens: profile.context_size,
            reserved_output_tokens: self.reserved_output_tokens,
            additional_items: session.additional_items,
            model_identity: profile.identity.clone(),
            reasoning_effort: self.reasoning_effort,
            reasoning_profile: self.reasoning_profile,
            max_reasoning_tokens: self.max_reasoning_tokens,
            planning_max_reasoning_tokens: self.planning_max_reasoning_tokens,
            action_max_reasoning_tokens: self.action_max_reasoning_tokens,
            sampling: self.sampling.clone(),
            maximum_queue_wait_ms: self.maximum_queue_wait_ms,
            maximum_runtime_ms: self.maximum_runtime_ms,
            step,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInferenceRecipe {
    pub version: u16,
    pub selected_profile: NativeSelectedProfile,
    pub behavior_profile: NativeSelectedProfile,
    pub schema_mode: SchemaMode,
    pub profile: LlamaCppServerProfile,
    pub connector_address: SocketAddr,
    pub attachment: LlamaCppAttachedBinding,
    pub readiness_source: NativeSupportingEvidence,
    pub runtime_source: NativeSupportingEvidence,
    pub adapter: NativeInferenceSwitches,
    pub generation: NativeGenerationTemplate,
}
pub struct RetainedNativeInferenceRecipe {
    recipe: NativeInferenceRecipe,
    pub source_sha256: Sha256Digest,
}
impl NativeInferenceRecipe {
    pub fn load(
        pin: &NativeSupportingEvidence,
        evidence: &EvidenceStore,
    ) -> Result<RetainedNativeInferenceRecipe> {
        let bytes = read_pin(&pin.path, pin.sha256)?;
        let recipe: Self = serde_json::from_slice(&bytes)?;
        if recipe.version != 1
            || recipe.readiness_source.sha256 != recipe.attachment.readiness_evidence_sha256
            || recipe.runtime_source.sha256 != recipe.attachment.runtime_evidence_sha256
        {
            return Err(NativeInferenceRecipeError::Binding(
                "recipe/evidence source identity",
            ));
        }
        let receipt = evidence.put_bytes(&bytes)?;
        Ok(RetainedNativeInferenceRecipe {
            recipe,
            source_sha256: receipt.sha256,
        })
    }
}
impl RetainedNativeInferenceRecipe {
    pub fn verify_runtime_manifest(
        &self,
        manifest: &crate::native_runtime_profile::RetainedNativeRuntimeManifest,
    ) -> Result<()> {
        let selected = manifest.manifest();
        self.verify_selection_parts(&selected.selected_profile,&selected.behavior_profile,selected.schema_mode,&selected.research.model_identity)
    }
    fn verify_selection_parts(&self,model:&NativeSelectedProfile,behavior:&NativeSelectedProfile,schema:SchemaMode,identity:&local_ai_core::ModelIdentity)->Result<()> {
        if !model.same_identity(&self.recipe.selected_profile)
            || !behavior.same_identity(&self.recipe.behavior_profile)
            || schema != self.recipe.schema_mode
            || identity != &self.recipe.profile.identity
        {
            return Err(NativeInferenceRecipeError::Binding(
                "complete runtime model/behavior selection",
            ));
        }
        Ok(())
    }
    pub fn recipe(&self) -> &NativeInferenceRecipe {
        &self.recipe
    }
    #[cfg(any(
        windows,
        all(target_os = "linux", feature = "native-attached-inference")
    ))]
    pub fn prepare(
        &self,
        context: &DesktopExecutionContext,
        evidence: &EvidenceStore,
        cancellation: Arc<AtomicBool>,
        turn: LlamaCppTurnMetadata,
    ) -> Result<NativeModelSessionRequest> {
        context.verify_roots()?;
        evidence.verify(self.source_sha256)?;
        if evidence.root().canonicalize()?
            != context
                .platform_state_root()
                .join("evidence")
                .canonicalize()?
        {
            return Err(NativeInferenceRecipeError::Binding(
                "selected core evidence root",
            ));
        }
        let recipe = &self.recipe;
        let expected_kind = match context.owner_intent() {
            Some(DesktopOwnerIntent::Ordinary) => LlamaCppTurnKind::Ordinary,
            Some(DesktopOwnerIntent::DurableOwner) => LlamaCppTurnKind::DurableOwner,
            None => return Err(NativeInferenceRecipeError::Binding("explicit owner intent")),
        };
        if !context.uses_owned_chat_core()
            || turn.kind != expected_kind
            || turn.initial_message == LlamaCppInitialMessage::Unspecified
            || turn.protocol != recipe.adapter.protocol
            || turn.llama_cpp_slot != recipe.adapter.llama_cpp_slot
        {
            return Err(NativeInferenceRecipeError::Binding(
                "actual chat entry/protocol/slot",
            ));
        }
        // Raw source hashes and model context/identity remain explicit; no model-format guessing.
        let model_raw = read_pin(
            &recipe.selected_profile.manifest_path,
            recipe.selected_profile.manifest_sha256,
        )?;
        let behavior_raw = read_pin(
            &recipe.behavior_profile.manifest_path,
            recipe.behavior_profile.manifest_sha256,
        )?;
        let readiness = read_pin(
            &recipe.readiness_source.path,
            recipe.readiness_source.sha256,
        )?;
        let runtime = read_pin(&recipe.runtime_source.path, recipe.runtime_source.sha256)?;
        let presentation = Arc::new(ToolPresentationSettings::from_behavior_manifest(
            &behavior_raw,
            recipe.schema_mode,
        )?);
        if presentation.identity().id != recipe.behavior_profile.id {
            return Err(NativeInferenceRecipeError::Binding("behavior id"));
        }
        if recipe.profile.identity != recipe.attachment.identity
            || recipe.profile.context_size != recipe.attachment.context_size
            || recipe.profile.expected_system_fingerprint != recipe.attachment.system_fingerprint
        {
            return Err(NativeInferenceRecipeError::Binding(
                "exact host profile/context/attachment",
            ));
        }
        let mut profile = recipe.profile.clone();
        let before = Sha256Digest::hash(&serde_json::to_vec(&profile)?);
        crate::native_foreground::bind_retained_cache_layout(&mut profile, &behavior_raw)?;
        let after = Sha256Digest::hash(&serde_json::to_vec(&profile)?);
        // No source may be silently replaced by a derived profile. Retain raw inputs first.
        for raw in [&model_raw, &behavior_raw, &readiness, &runtime] {
            evidence.put_bytes(raw)?;
        }
        let chat = context.paths().root().join("native-model");
        private_directory(&chat)?;
        let journal = chat.join("model-stream.jsonl");
        private_journal(&journal)?;
        let cache = chat.join("prompt-cache");
        private_directory(&cache)?;
        let projection = LlamaCppProjectionRuntime {
            version: 1,
            conversation_id: context.conversation_id(),
            python_executable: recipe.adapter.projection.python_executable.clone(),
            python_sha256: recipe.adapter.projection.python_sha256,
            state_root: cache.canonicalize()?,
            model_stream_journal: journal.canonicalize()?,
            timeout_ms: recipe.adapter.projection.timeout_ms,
            maximum_input_bytes: recipe.adapter.projection.maximum_input_bytes,
            maximum_output_bytes: recipe.adapter.projection.maximum_output_bytes,
        };
        // NativeModelSession validates/binds this same projection; it does not invoke Python/model on attachment.
        let image = if recipe.adapter.image_input_enabled {
            Some(evidence.root().canonicalize()?)
        } else {
            None
        };
        let settings = NativeModelAdapterSettings {
            stable_platform_prefix: recipe.adapter.stable_platform_prefix,
            historical_tool_recovery: recipe.adapter.historical_tool_recovery,
            owner_tool_recovery: recipe.adapter.owner_tool_recovery,
            exact_token_cache: recipe
                .adapter
                .exact_token_cache_enabled
                .then(LlamaCppExactTokenCache::default),
            image_evidence_root: image.clone(),
            diagnostic_prompt_cache: recipe.adapter.diagnostic_prompt_cache,
            stream_journal: Some(NativeModelStreamJournal {
                path: journal.canonicalize()?,
                maximum_bytes: recipe.adapter.stream_maximum_bytes,
            }),
            projection: Some(projection.clone()),
            turn: turn.clone(),
        };
        let preparation=evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({
   "schema":"local-ai.native-inference-preparation.v1","recipe_source_sha256":self.source_sha256,
   "selected_profile":recipe.selected_profile,"behavior_profile":recipe.behavior_profile,
   "before_layout_profile_sha256":before,"after_layout_profile_sha256":after,
   "actual_context_tokens":profile.context_size,"attachment":recipe.attachment,"connector_address":recipe.connector_address,
   "execution_host_id":context.host_id(),"agent_id":context.agent_id(),"conversation_id":context.conversation_id(),
   "derived_stream_journal":journal,"derived_projection":projection,"derived_image_evidence_root":image,
   "actual_entry":turn,"model_invoked":false,"owns_inference_process":false,
  }))?)?;
        Ok(NativeModelSessionRequest {
            profile,
            address: recipe.connector_address,
            binding: recipe.attachment.clone(),
            selected_profile: recipe.selected_profile.clone(),
            behavior_profile: recipe.behavior_profile.clone(),
            presentation,
            settings,
            settings_source_sha256: preparation.sha256,
            cancellation,
        })
    }
}
pub(crate) fn read_pin(path: &Path, sha: Sha256Digest) -> Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err(NativeInferenceRecipeError::Binding(
            "absolute pinned source",
        ));
    }
    let parent = local_ai_host::filesystem::Root::open(
        path.parent()
            .ok_or(NativeInferenceRecipeError::Binding("source parent"))?,
    )
    .map_err(|e| io::Error::other(e.to_string()))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(NativeInferenceRecipeError::Binding("source name"))?;
    let (mut file, before) = parent
        .open_read(name)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut bytes = Vec::new();
    (&mut file).take(MAX_SOURCE + 1).read_to_end(&mut bytes)?;
    let (_, after) = parent
        .open_read(name)
        .map_err(|e| io::Error::other(e.to_string()))?;
    if bytes.len() as u64 > MAX_SOURCE
        || before != after
        || before != local_ai_host::filesystem::file_state(&file)?
        || Sha256Digest::hash(&bytes) != sha
    {
        return Err(NativeInferenceRecipeError::Binding(
            "changed/oversized source",
        ));
    }
    Ok(bytes)
}
fn private_directory(path: &Path) -> Result<()> {
    match local_ai_host::private_fs::create_directory(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    if !local_ai_host::is_canonical_path(path)? {
        return Err(NativeInferenceRecipeError::Binding(
            "canonical private chat state",
        ));
    }
    let _root =
        local_ai_host::filesystem::Root::open(path).map_err(|e| io::Error::other(e.to_string()))?;
    if !local_ai_host::private_fs::is_owner_private(path)? {
        return Err(NativeInferenceRecipeError::Binding("private chat state"));
    }
    Ok(())
}
fn private_journal(path: &Path) -> Result<()> {
    match local_ai_host::private_fs::create_file(path, true) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let parent = local_ai_host::filesystem::Root::open(
        path.parent()
            .ok_or(NativeInferenceRecipeError::Binding("journal parent"))?,
    )
    .map_err(|e| io::Error::other(e.to_string()))?;
    parent
        .open_read("model-stream.jsonl")
        .map_err(|e| io::Error::other(e.to_string()))?;
    if !local_ai_host::private_fs::is_owner_private(path)? {
        return Err(NativeInferenceRecipeError::Binding("private chat journal"));
    }
    Ok(())
}

#[cfg(all(test,any(windows,all(target_os="linux",feature="native-attached-inference"))))]
#[path = "native_runtime_recipe_binding_tests.rs"]
mod runtime_binding_tests;

/// Typed codec fixture only: it writes synthetic profile/observation files and
/// never starts a model, interpreter, transport, or process.
#[cfg(test)]
pub(crate) fn synthetic_fixture_recipe(root:&Path)->NativeInferenceRecipe { tests::recipe(root) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cumulative_agent_session::CumulativeAgentSessionScope,
        execution_context::DesktopProjectTarget,
    };
    use local_ai_core::{
        ConversationId, OwnerId, PlanId, PlanNodeId, ProjectId, TaskId, ToolCallConstraint,
        WorkbenchId,
    };
    use serde_json::json;
    fn write_pin(path: &Path, bytes: &[u8]) -> NativeSupportingEvidence {
        std::fs::write(path, bytes).unwrap();
        NativeSupportingEvidence {
            path: path.canonicalize().unwrap(),
            sha256: Sha256Digest::hash(bytes),
        }
    }
    fn template() -> NativeGenerationTemplate {
        NativeGenerationTemplate {
            checklist_enabled: Some(false),
            reserved_output_tokens: 7001,
            reasoning_effort: ReasoningEffort::High,
            reasoning_profile: CumulativeAgentReasoningProfile::MaxExceptImplementation,
            max_reasoning_tokens: Some(3456),
            planning_max_reasoning_tokens: Some(2345),
            action_max_reasoning_tokens: Some(1234),
            sampling: SamplingParameters::greedy(),
            maximum_queue_wait_ms: 123456,
            maximum_runtime_ms: 987654,
            step: CumulativeLocalAgentStepPolicy {
                expected_completion_text: "explicit fixture completion".into(),
                remaining_attempts: 93,
                nested_research_queue_wait_ms: 54321,
                nested_research_maximum_runtime_ms: 234567,
                required_tool_call: None,
                checklist_max_reasoning: false,
                checklist_reasoning_effort: Some(ReasoningEffort::High),
                completion_trigger:
                    crate::platform::CumulativeAgentCompletionTrigger::ExplicitTextOnly,
                action_meta_protocol:
                    crate::cumulative_action_meta::CumulativeActionMetaProtocol::Combined,
            },
        }
    }
    pub(super) fn recipe(root: &Path) -> NativeInferenceRecipe {
        let mut profile = crate::inference_runtime::tests::profile(root);
        profile.context_size = 98304;
        profile.identity.multimodal_enabled = true;
        profile
            .chat_template_boolean_options
            .insert("model_specific_fixture_switch".into(), true);
        let model = write_pin(
            &root.join("selected.json"),
            br#"{"profile":{"id":"fixture"},"synthetic":true}"#,
        );
        let behavior = write_pin(
            &root.join("behavior.json"),
            include_bytes!("../../../config/prompt-cache/stable-history-v1.json"),
        );
        let ready = write_pin(
            &root.join("readiness.json"),
            br#"{"synthetic_readiness":true}"#,
        );
        let runtime = write_pin(
            &root.join("runtime.json"),
            br#"{"synthetic_inference_host":true}"#,
        );
        let python = write_pin(
            &root.join("synthetic-interpreter-not-executed"),
            b"synthetic fixture; no interpreter executed",
        );
        NativeInferenceRecipe {
            version: 1,
            selected_profile: NativeSelectedProfile {
                id: "fixture".into(),
                manifest_path: model.path,
                manifest_sha256: model.sha256,
            },
            behavior_profile: NativeSelectedProfile {
                id: "stable-history-v1".into(),
                manifest_path: behavior.path,
                manifest_sha256: behavior.sha256,
            },
            schema_mode: SchemaMode::Requested,
            connector_address: "127.0.0.1:29999".parse().unwrap(),
            attachment: LlamaCppAttachedBinding {
                version: 1,
                identity: profile.identity.clone(),
                context_size: profile.context_size,
                system_fingerprint: profile.expected_system_fingerprint.clone(),
                runtime_generation: "fixture-generation".into(),
                readiness_evidence_sha256: ready.sha256,
                runtime_evidence_sha256: runtime.sha256,
                inference_host_process_id: None,
            },
            profile,
            readiness_source: ready,
            runtime_source: runtime,
            adapter: NativeInferenceSwitches {
                stable_platform_prefix: true,
                historical_tool_recovery: false,
                owner_tool_recovery: true,
                exact_token_cache_enabled: true,
                image_input_enabled: true,
                diagnostic_prompt_cache: Some(true),
                stream_maximum_bytes: 64 * 1024 * 1024,
                projection: NativeProjectionRecipe {
                    python_executable: python.path,
                    python_sha256: python.sha256,
                    timeout_ms: 10000,
                    maximum_input_bytes: 4 * 1024 * 1024,
                    maximum_output_bytes: 6 * 1024 * 1024,
                },
                protocol: LlamaCppTurnProtocol::LlamaCppOpenAiV1,
                llama_cpp_slot: Some(2),
            },
            generation: template(),
        }
    }
    fn context(root: &Path, agent: &str) -> DesktopExecutionContext {
        fn private(path: &Path) {
            if !path.exists() {
                local_ai_host::private_fs::create_directory(path).unwrap();
            }
        }
        let app = root.join("app");
        private(&app);
        private(&app.join("tool-runtime"));
        private(&app.join("tool-runtime/chats"));
        let cid = ConversationId::new();
        let chat = app.join("tool-runtime/chats").join(cid.to_string());
        private(&chat);
        private(&chat.join("core"));
        let project = root.join("owner-project");
        private(&project);
        DesktopExecutionContext::for_owned_chat(
            "pc".into(),
            agent.into(),
            cid,
            CumulativeAgentSessionScope {
                owner_id: OwnerId::new(),
                workbench_id: WorkbenchId::new(),
                task_id: TaskId::new(),
                plan_id: PlanId::new(),
                plan_revision: 1,
                plan_integrity_sha256: Sha256Digest::hash(b"context fixture"),
                node_id: PlanNodeId::new(),
            },
            DesktopProjectTarget::Project {
                project_id: ProjectId::new(),
                root: project,
            },
            &app,
        )
        .unwrap()
    }
    fn retain(
        recipe: &NativeInferenceRecipe,
        root: &Path,
        evidence: &EvidenceStore,
    ) -> RetainedNativeInferenceRecipe {
        let pin = write_pin(
            &root.join("recipe.json"),
            &serde_json::to_vec(recipe).unwrap(),
        );
        NativeInferenceRecipe::load(&pin, evidence).unwrap()
    }
    fn entry() -> LlamaCppTurnMetadata {
        LlamaCppTurnMetadata {
            kind: LlamaCppTurnKind::Ordinary,
            initial_message: LlamaCppInitialMessage::Chat,
            protocol: LlamaCppTurnProtocol::LlamaCppOpenAiV1,
            llama_cpp_slot: Some(2),
        }
    }
    fn session_input(label: &str, at: i64) -> NativeGenerationSessionInput {
        NativeGenerationSessionInput {
            initial_continuation: label.into(),
            initial_continuation_evidence_sha256: Sha256Digest::hash(label.as_bytes()),
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: at,
            previous_owner_interaction_at_ms: Some(at - 1),
            additional_items: vec![],
            required_tool_call: None,
        }
    }
    #[test]
    fn faithful_profile_roundtrip_preserves_every_mode_limits_context_and_nanoseconds() {
        use local_ai_model::{
            LlamaCppReasoningBudgetSupport as B, LlamaCppReasoningFormat as F,
            LlamaCppReasoningSupport as R, LlamaCppToolChoice as T, LlamaCppWireProtocol as W,
        };
        let temp = tempfile::tempdir().unwrap();
        let mut profile = recipe(temp.path()).profile;
        profile.request_timeout = std::time::Duration::new(123, 456789123);
        profile.control_timeout = std::time::Duration::new(7, 123);
        profile.transport_limits.max_request_bytes = 1234567;
        profile.tool_schema_limits.max_argument_bytes = 765432;
        for wire in [
            W::LlamaCpp,
            W::StrataHeldContextV1,
            W::VllmOpenAiV1,
            W::LlamaCppOpenAiV1,
        ] {
            for support in [
                R::Disabled,
                R::LowAndHigh,
                R::LowMediumAndXHigh,
                R::NoneAndHigh,
            ] {
                for budget in [B::Disabled, B::PerRequest] {
                    for format in [F::None, F::Deepseek, F::Auto] {
                        for choice in [T::Auto, T::Required] {
                            profile.wire_protocol = wire;
                            profile.reasoning_support = support;
                            profile.reasoning_budget_support = budget;
                            profile.reasoning_format = format;
                            profile.tool_choice = choice;
                            let bytes = serde_json::to_vec(&profile).unwrap();
                            assert_eq!(
                                serde_json::from_slice::<LlamaCppServerProfile>(&bytes).unwrap(),
                                profile
                            );
                        }
                    }
                }
            }
        }
        let mut raw = serde_json::to_value(&profile).unwrap();
        raw["invented_context_default"] = json!(1);
        assert!(serde_json::from_value::<LlamaCppServerProfile>(raw).is_err());
        let mut raw = serde_json::to_value(&profile).unwrap();
        raw.as_object_mut().unwrap().remove("context_size");
        assert!(serde_json::from_value::<LlamaCppServerProfile>(raw).is_err());
    }
    #[test]
    fn reusable_generation_keeps_exact_controls_and_receives_only_current_chat_facts() {
        let temp = tempfile::tempdir().unwrap();
        let selected = recipe(temp.path());
        let generation = selected.generation;
        let first = generation
            .bind(&selected.profile, session_input("first current chat", 100))
            .unwrap();
        let mut profile = selected.profile.clone();
        profile.context_size = 73728;
        let mut second_input = session_input("second current chat", 200);
        second_input.required_tool_call = Some(ToolCallConstraint {
            name: "file.read".into(),
            arguments: json!({"path":"current.txt"}),
        });
        let second = generation.bind(&profile, second_input).unwrap();
        assert_eq!(first.context_window_tokens, 98304);
        assert_eq!(second.context_window_tokens, 73728);
        assert_eq!(second.model_identity, profile.identity);
        assert_eq!(second.reserved_output_tokens, 7001);
        assert_eq!(second.maximum_queue_wait_ms, 123456);
        assert_eq!(second.maximum_runtime_ms, 987654);
        assert_eq!(second.max_reasoning_tokens, Some(3456));
        assert_eq!(second.action_max_reasoning_tokens, Some(1234));
        assert_eq!(second.sampling, generation.sampling);
        assert_eq!(
            second.step.action_meta_protocol,
            generation.step.action_meta_protocol
        );
        assert_eq!(second.initial_continuation, "second current chat");
        assert_eq!(second.session_started_at_ms, 200);
        assert_eq!(second.previous_owner_interaction_at_ms, Some(199));
        assert!(first.step.required_tool_call.is_none());
        let mut stale = generation;
        stale.step.required_tool_call = second.step.required_tool_call;
        assert!(stale.bind(&profile, session_input("new", 300)).is_err());
    }
    #[test]
    fn pinned_load_rejects_missing_tampered_oversized_and_mismatched_source_refs() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let mut selected = recipe(temp.path());
        let path = temp.path().join("source.json");
        let mut pin = write_pin(&path, &serde_json::to_vec(&selected).unwrap());
        let original = pin.sha256;
        pin.sha256 = Sha256Digest::hash(b"wrong");
        assert!(NativeInferenceRecipe::load(&pin, &evidence).is_err());
        pin.sha256 = original;
        std::fs::remove_file(&path).unwrap();
        assert!(NativeInferenceRecipe::load(&pin, &evidence).is_err());
        selected.attachment.readiness_evidence_sha256 = Sha256Digest::hash(b"unrelated readiness");
        pin = write_pin(&path, &serde_json::to_vec(&selected).unwrap());
        assert!(NativeInferenceRecipe::load(&pin, &evidence).is_err());
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_SOURCE + 1).unwrap();
        drop(file);
        assert!(NativeInferenceRecipe::load(&pin, &evidence).is_err());
    }
    #[test]
    fn saved_recipe_binding_accepts_verified_alias_locators_and_rejects_changed_identity(){
        let temp=tempfile::tempdir().unwrap();let evidence=EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let selected=recipe(temp.path());let pin=write_pin(&temp.path().join("recipe.json"),&serde_json::to_vec(&selected).unwrap());
        let retained=NativeInferenceRecipe::load(&pin,&evidence).unwrap();
        let mut model=selected.selected_profile.clone();let mut behavior=selected.behavior_profile.clone();
        for (profile,name) in [(&mut model,"model-alias.json"),(&mut behavior,"behavior-alias.json")]{
            let bytes=read_pin(&profile.manifest_path,profile.manifest_sha256).unwrap();
            let copy=write_pin(&temp.path().join(name),&bytes);profile.manifest_path=copy.path;
            read_pin(&profile.manifest_path,profile.manifest_sha256).unwrap();
        }
        assert_ne!(model.manifest_path,selected.selected_profile.manifest_path);
        retained.verify_selection_parts(&model,&behavior,selected.schema_mode,&selected.profile.identity).unwrap();
        behavior.manifest_sha256=Sha256Digest::hash(b"different behavior");assert!(retained.verify_selection_parts(&model,&behavior,selected.schema_mode,&selected.profile.identity).is_err());
        behavior=selected.behavior_profile.clone();model.id="another model".into();assert!(retained.verify_selection_parts(&model,&behavior,selected.schema_mode,&selected.profile.identity).is_err());
        model=selected.selected_profile.clone();let mut identity=selected.profile.identity.clone();identity.model="another model".into();assert!(retained.verify_selection_parts(&model,&behavior,selected.schema_mode,&identity).is_err());
    }
    #[test]
    #[cfg(any(
        windows,
        all(target_os = "linux", feature = "native-attached-inference")
    ))]
    fn same_recipe_prepares_distinct_chat_paths_and_exact_context_layout_and_cache_switches() {
        let temp = tempfile::tempdir().unwrap();
        let selected = recipe(temp.path());
        let first = context(temp.path(), "D1");
        let second = context(temp.path(), "W1");
        let a = EvidenceStore::open(first.platform_state_root().join("evidence")).unwrap();
        let b = EvidenceStore::open(second.platform_state_root().join("evidence")).unwrap();
        let retained = retain(&selected, temp.path(), &a);
        let other = retain(&selected, temp.path(), &b);
        let cancel = Arc::new(AtomicBool::new(false));
        let input = retained
            .prepare(&first, &a, cancel.clone(), entry())
            .unwrap();
        let peer = other
            .prepare(&second, &b, Arc::new(AtomicBool::new(false)), entry())
            .unwrap();
        assert!(Arc::ptr_eq(&input.cancellation, &cancel));
        assert_eq!(input.profile.context_size, selected.profile.context_size);
        assert_eq!(input.profile.identity, selected.profile.identity);
        assert_eq!(
            input.profile.request_timeout,
            selected.profile.request_timeout
        );
        assert_eq!(
            input
                .profile
                .chat_template_boolean_options
                .get("model_specific_fixture_switch"),
            Some(&true)
        );
        assert_eq!(
            input
                .profile
                .chat_template_boolean_options
                .get("platform_tools_before_fresh_state"),
            Some(&true)
        );
        assert!(
            !selected
                .profile
                .chat_template_boolean_options
                .contains_key("platform_tools_before_fresh_state")
        );
        assert_eq!(
            input.settings.image_evidence_root,
            Some(a.root().canonicalize().unwrap())
        );
        let projection = input.settings.projection.as_ref().unwrap();
        let peer_projection = peer.settings.projection.as_ref().unwrap();
        assert_eq!(projection.conversation_id, first.conversation_id());
        assert_eq!(peer_projection.conversation_id, second.conversation_id());
        assert_ne!(projection.state_root, peer_projection.state_root);
        assert!(projection.state_root.starts_with(first.paths().root()));
        assert_eq!(
            projection.model_stream_journal,
            input.settings.stream_journal.as_ref().unwrap().path
        );
        assert!(input.settings.exact_token_cache.is_some());
        assert_eq!(input.settings.turn.llama_cpp_slot, Some(2));
        let proof = a.verify(input.settings_source_sha256).unwrap();
        let receipt: serde_json::Value = serde_json::from_slice(
            &a.read_verified(proof.sha256, proof.bytes, MAX_SOURCE)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            receipt["before_layout_profile_sha256"],
            json!(Sha256Digest::hash(
                &serde_json::to_vec(&selected.profile).unwrap()
            ))
        );
        assert_ne!(
            receipt["before_layout_profile_sha256"],
            receipt["after_layout_profile_sha256"]
        );
        assert_eq!(receipt["model_invoked"], false);
        let mut disabled = selected.clone();
        disabled.adapter.exact_token_cache_enabled = false;
        let off = retain(&disabled, temp.path(), &a)
            .prepare(&first, &a, cancel, entry())
            .unwrap();
        assert!(off.settings.exact_token_cache.is_none());
        // Constructor reads pinned settings; it neither starts a model nor executes the synthetic interpreter.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut off = off;
        off.address = listener.local_addr().unwrap();
        let attached = crate::native_model_session::NativeModelSession::attach(off, &a).unwrap();
        a.verify(attached.configuration_evidence_sha256()).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    #[test]
    #[cfg(any(
        windows,
        all(target_os = "linux", feature = "native-attached-inference")
    ))]
    fn actual_entry_protocol_slot_owner_intent_and_core_evidence_are_required_before_resources() {
        let temp = tempfile::tempdir().unwrap();
        let selected = recipe(temp.path());
        let context = context(temp.path(), "D1");
        let evidence = EvidenceStore::open(context.platform_state_root().join("evidence")).unwrap();
        let saved = retain(&selected, temp.path(), &evidence);
        for bad in [
            LlamaCppTurnMetadata {
                kind: LlamaCppTurnKind::DurableOwner,
                ..entry()
            },
            LlamaCppTurnMetadata {
                initial_message: LlamaCppInitialMessage::Unspecified,
                ..entry()
            },
            LlamaCppTurnMetadata {
                protocol: LlamaCppTurnProtocol::NativeHeldContext,
                ..entry()
            },
            LlamaCppTurnMetadata {
                llama_cpp_slot: Some(3),
                ..entry()
            },
        ] {
            assert!(
                saved
                    .prepare(&context, &evidence, Arc::new(AtomicBool::new(false)), bad)
                    .is_err()
            );
            assert!(!context.paths().root().join("native-model").exists());
        }
        let unrelated = EvidenceStore::open(temp.path().join("wrong-core-evidence")).unwrap();
        assert!(
            saved
                .prepare(
                    &context,
                    &unrelated,
                    Arc::new(AtomicBool::new(false)),
                    entry()
                )
                .is_err()
        );
        let durable = context.with_owner_intent(DesktopOwnerIntent::DurableOwner);
        // Durable authorization does not rewrite the saved original chat-message style into Goal.
        let chat = saved
            .prepare(
                &durable,
                &evidence,
                Arc::new(AtomicBool::new(false)),
                LlamaCppTurnMetadata {
                    kind: LlamaCppTurnKind::DurableOwner,
                    ..entry()
                },
            )
            .unwrap();
        assert_eq!(
            chat.settings.turn.initial_message,
            LlamaCppInitialMessage::Chat
        );
        let imported = saved
            .prepare(
                &durable,
                &evidence,
                Arc::new(AtomicBool::new(false)),
                LlamaCppTurnMetadata {
                    kind: LlamaCppTurnKind::DurableOwner,
                    initial_message: LlamaCppInitialMessage::Goal,
                    ..entry()
                },
            )
            .unwrap();
        assert_eq!(
            imported.settings.turn.initial_message,
            LlamaCppInitialMessage::Goal
        );
    }
    #[test]
    #[cfg(any(
        windows,
        all(target_os = "linux", feature = "native-attached-inference")
    ))]
    fn changed_selected_behavior_readiness_or_runtime_pins_never_create_chat_cache() {
        let temp = tempfile::tempdir().unwrap();
        let selected = recipe(temp.path());
        let context = context(temp.path(), "D1");
        let evidence = EvidenceStore::open(context.platform_state_root().join("evidence")).unwrap();
        let saved = retain(&selected, temp.path(), &evidence);
        for path in [
            &selected.selected_profile.manifest_path,
            &selected.behavior_profile.manifest_path,
            &selected.readiness_source.path,
            &selected.runtime_source.path,
        ] {
            let original = std::fs::read(path).unwrap();
            std::fs::write(path, b"changed fixture source").unwrap();
            assert!(
                saved
                    .prepare(
                        &context,
                        &evidence,
                        Arc::new(AtomicBool::new(false)),
                        entry()
                    )
                    .is_err()
            );
            assert!(!context.paths().root().join("native-model").exists());
            std::fs::write(path, original).unwrap();
        }
    }
    #[test]
    #[cfg(all(target_os = "linux", feature = "native-attached-inference"))]
    fn existing_derived_cache_symlink_cannot_redirect_state_outside_chat() {
        let temp = tempfile::tempdir().unwrap();
        let selected = recipe(temp.path());
        let context = context(temp.path(), "D1");
        let evidence = EvidenceStore::open(context.platform_state_root().join("evidence")).unwrap();
        let saved = retain(&selected, temp.path(), &evidence);
        let outside = temp.path().join("unrelated-owner-files");
        local_ai_host::private_fs::create_directory(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, context.paths().root().join("native-model")).unwrap();
        assert!(
            saved
                .prepare(
                    &context,
                    &evidence,
                    Arc::new(AtomicBool::new(false)),
                    entry()
                )
                .is_err()
        );
        assert_eq!(std::fs::read_dir(outside).unwrap().count(), 0);
    }
}
