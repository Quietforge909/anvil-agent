//! Factory-level component proof with the exact accepted complete runtime input.
//! No Core/task/model/process is opened; disabled fixture resources stay explicit.
use super::*;
use crate::native_desktop_tools::{self, DesktopToolRevision};
use local_ai_core::ConversationId;
fn pin(path: &Path, value: &impl serde::Serialize) -> NativeSupportingEvidence {
    native_desktop_tools::tests::write(path, &serde_json::to_vec(value).unwrap())
}
#[test]
fn saved_and_new_prepare_and_preprepare_availability_adopt_desktop_tools_without_rebinding() {
    let (_temp, mut startup, mut chat) = super::tests::fixture();
    let root = startup.platform_config.state.directory.clone();
    let mut runtime = native_desktop_tools::tests::accepted();
    runtime.execution_host_id = "H1".into();
    let path = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_INFERENCE_RECIPE")
            .expect("exact accepted inference recipe"),
    );
    let raw = std::fs::read(&path).unwrap();
    let mut recipe: NativeInferenceRecipe = serde_json::from_slice(&raw).unwrap();
    // Host is the component execution host; exact inference identity unchanged.
    recipe.selected_profile = runtime.selected_profile.clone();
    recipe.behavior_profile = runtime.behavior_profile.clone();
    recipe.schema_mode = runtime.schema_mode;
    assert_eq!(recipe.profile.identity, runtime.research.model_identity);
    let recipe_pin = pin(&root.join("recipe.json"), &recipe);
    let obsolete = native_desktop_tools::tests::write(
        &root.join("obsolete-common.txt"),
        b"old supporting source",
    );
    let mut old = runtime.clone();
    old.supporting_evidence.push(obsolete.clone());
    let base = pin(&root.join("old-runtime.json"), &old);
    let agent = &mut startup.agents[0];
    agent.selected_profile = runtime.selected_profile.clone();
    agent.behavior_profile = runtime.behavior_profile.clone();
    agent.runtime_manifest = base.clone();
    agent.inference_recipe = recipe_pin.clone();
    agent.model.profile_id = agent.selected_profile.id.clone();
    agent.model.manifest_sha256 = Some(agent.selected_profile.manifest_sha256);
    agent.model.context_tokens = recipe.profile.context_size;
    startup.defaults.initial_model = agent.model.clone();
    chat.model = Some(agent.model.clone());
    let protected_before = serde_json::to_value(&startup).unwrap();
    let dir = root.join("native-desktop-tools");
    private_fs::create_directory(&dir).unwrap();
    let template = pin(&dir.join("template.json"), &runtime);
    let revision = DesktopToolRevision {
        version: 1,
        execution_host_id: "H1".into(),
        execution_os: "windows".into(),
        template,
    };
    crate::private_state::atomic_pointer(
        &Root::open(&dir).unwrap(),
        "current.json",
        &serde_json::to_vec(&revision).unwrap(),
    )
    .unwrap();
    std::fs::remove_file(obsolete.path).unwrap();
    startup.validate(&root, "H1").unwrap();
    let factory = StartupFactory {
        manifest: startup,
        root: root.clone(),
        evidence_root: root.join("evidence"),
        owner_registry: Mutex::new(None),
        _native_vectors: Vec::new(),
    };
    // This is the same pre-prepare verifier used by startup/catalog availability.
    factory
        .verify_agent(&factory.manifest.agents[0], OwnerAccessMode::Full)
        .unwrap();
    assert!(!std::fs::read_dir(&dir).unwrap().any(|row| {
        row.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("runtime-")
    }));
    let request = NativeChatWorkerStartRequest {
        chat: chat.clone(),
        first_message: None,
        initial_request_id: None,
        queue_database: root.join("queue.sqlite"),
    };
    let prepared = factory.prepare(&request).unwrap();
    assert_ne!(prepared.runtime_manifest.sha256, base.sha256);
    assert_eq!(prepared.inference_recipe.sha256, recipe_pin.sha256);
    assert_eq!(prepared.selected_profile, runtime.selected_profile);
    assert_eq!(prepared.behavior_profile, runtime.behavior_profile);
    assert_eq!(prepared.chat, chat);
    assert_eq!(
        serde_json::to_value(&factory.manifest).unwrap(),
        protected_before
    );
    let selection_before = serde_json::to_value(factory.resolve_selection(&chat).unwrap()).unwrap();
    let repeat = factory.prepare(&request).unwrap();
    assert_eq!(
        repeat.runtime_manifest.sha256,
        prepared.runtime_manifest.sha256
    );
    assert_eq!(
        serde_json::to_value(factory.resolve_selection(&chat).unwrap()).unwrap(),
        selection_before
    );
    // A second new owner chat follows the very same resolver, no per-chat rebind.
    let mut new = chat.clone();
    new.id = uuid::Uuid::new_v4().to_string();
    new.conversation_id = ConversationId::new();
    let next = factory
        .prepare(&NativeChatWorkerStartRequest {
            chat: new.clone(),
            first_message: None,
            initial_request_id: None,
            queue_database: root.join("queue.sqlite"),
        })
        .unwrap();
    assert_eq!(
        next.runtime_manifest.sha256,
        prepared.runtime_manifest.sha256
    );
    assert_eq!(next.chat, new);
    assert!(!root.join("tool-runtime").exists());
    assert!(!root.join("queue.sqlite").exists());
}
