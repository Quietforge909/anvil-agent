//! Native owner-facing metadata. Core messages, goals and tool effects remain
//! in the cumulative stores; this boundary never starts inference or a goal.
#[path = "owner/frontend.rs"]
mod frontend;
#[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
#[path="owner/live.rs"]
mod live;
#[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
pub(in crate::service) use live::activity_stream_address;
#[path="owner/client_state.rs"]
mod client_state;
#[path = "owner/library.rs"]
mod library;
#[path = "owner/scheduling.rs"]
mod scheduling;
#[path = "owner/attachments.rs"]
pub(in crate::service) mod attachments;
pub use library::NativeOwnerLibraryBinding;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/chat_control.rs"]
mod chat_control;
#[cfg(windows)]
#[path = "owner/owned_jobs.rs"]
mod owned_jobs;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use chat_control::NativeChatIngressBinding;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/runtime.rs"]
mod runtime;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use runtime::NativeOwnerRuntimeRoster;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/connections.rs"]
mod connections;
pub(crate) use connections::activation::NativeAgentServiceDescriptor;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use connections::activation::NativeAgentActivationService;
pub(crate) use connections::activation::{NativeServiceProcessReceipt,NativeServiceReadinessReceipt};
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/hardware.rs"]
mod hardware;
#[path = "owner/gguf_inspect.rs"]
pub(crate) mod gguf_inspect;
#[path = "owner/local_models.rs"]
mod local_models;
#[path = "owner/local_bridge_tools.rs"]
mod local_bridge_tools;
#[path = "owner/local_chat_bridge.rs"]
mod local_chat_bridge;
#[path = "owner/public_pod.rs"]
mod public_pod;
#[cfg(windows)]
#[path="owner/wsl.rs"]
mod wsl;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/chat_settings.rs"]
mod chat_settings;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/model_settings.rs"]
mod model_settings;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/goal_timing.rs"]
mod goal_timing;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/skills.rs"]
mod skills;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use skills::comparisons::{NativeSkillComparisonService,NativeSkillComparisonExecutor};
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use skills::comparisons as native_skill_comparisons;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/teams.rs"]
mod teams;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub(in crate::service) use teams::artifacts::{GeneratedFileDownload, address as generated_file_address};
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/transcript.rs"]
mod transcript;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/storage.rs"]
mod storage;
#[cfg(windows)]
#[path = "owner/api_keys.rs"]
mod api_keys;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/devices.rs"]
pub(in crate::service) mod devices;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/device_inference.rs"]
mod device_inference;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/device_ui.rs"]
mod device_ui;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "owner/device_relocation.rs"]
pub(crate) mod device_relocation;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub(in crate::service) use transcript::transcript_address;
use crate::owner_ui_registry::{
    ChatPreferences, ModelProfileReference, NewChat, NewProject, OwnerUiRegistry, RegistryError, SelectTarget,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, sync::{Arc, Mutex}};

pub(super) struct OwnerApi {
    registry: Mutex<OwnerUiRegistry>,
    host_id: String,
    platform_root: PathBuf,
    control_root: PathBuf,
    activities: Mutex<BTreeMap<String, Arc<crate::native_activity::NativeActivityStore>>>,
    live_cursors: Mutex<BTreeMap<String,crate::native_activity::NativeLiveCursor>>,
    ingress_gate: Mutex<()>,
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    device_listener: devices::listener::DevicePeerListener,
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    device_relays: devices::connector_relay::DeviceRelayRegistry,
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    device_frontend: Mutex<Option<Arc<crate::frontend_assets::FrontendAssets>>>,
    #[cfg(windows)]
    owned_job_cleanup: Arc<Mutex<()>>,
    library: Mutex<Option<NativeOwnerLibraryBinding>>,
    local_models: Mutex<local_models::LocalModelsState>,
    local_models_op: Mutex<()>,
    local_models_scan_cache: Mutex<Option<local_models::ScanCacheEntry>>,
    local_models_thinking: Arc<Mutex<local_models::ActiveThinkingCache>>,
    local_chat_bridge: Arc<local_chat_bridge::LocalChatBridge>,
    public_pod: Arc<Mutex<public_pod::PublicPodState>>,
    public_pod_op: Arc<Mutex<()>>,
    pod_setup: Arc<Mutex<public_pod::PodSetupStatus>>,
    hardware_cache: Mutex<Option<(std::time::Instant, Value)>>,
    scheduler_error: Mutex<Option<String>>,
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    ingress: Mutex<Option<Arc<NativeChatIngressBinding>>>,
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub(in crate::service) skill_comparisons: Mutex<Option<Arc<NativeSkillComparisonService>>>,
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    agent_activations: Mutex<Option<Arc<connections::activation::NativeAgentActivationService>>>,
    #[cfg(windows)]
    connector_jobs: Mutex<Option<Arc<connections::jobs::NativeConnectorJobService>>>,
    #[cfg(windows)]
    wsl_sessions:wsl::WslSessions,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Snapshot {},
    ProjectCreate { id: String, name: String, root: PathBuf },
    ProjectUpdate { id: String, revision: u64, name: String, root: PathBuf },
    ProjectRetire { id: String, revision: u64 },
    ChatCreate {
        id: String,
        name: String,
        agent_id: String,
        target: Target,
        #[serde(default)]
        model: Option<ModelProfileReference>,
    },
    ChatRename { id: String, revision: u64, name: String },
    ChatPreferences { id: String, revision: u64, preferences: ChatPreferences },
    ChatArchive { id: String, revision: u64, archived: bool },
    ChatDelete { id: String, revision: u64 },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Target {
    Project { id: String },
    General { working_directory: PathBuf },
}

impl OwnerApi {
    pub(in crate::service) fn native_team_control(&self, request:&[u8])->Result<Value,Box<dyn std::error::Error>> {
        let _gate=self.ingress_gate.lock().map_err(|_|std::io::Error::other("Owner lifecycle unavailable"))?;
        crate::teams::execute(&self.control_root.join("teams").join("teams.sqlite3"),request)
    }
    pub(super) fn new(registry: OwnerUiRegistry, host_id: String, platform_root: PathBuf, control_root: PathBuf) -> Self {
        let local_chat_bridge = Arc::new(local_chat_bridge::LocalChatBridge::open(&control_root));
        Self { registry: Mutex::new(registry), host_id, platform_root, control_root, activities: Mutex::new(BTreeMap::new()), live_cursors:Mutex::new(BTreeMap::new()), ingress_gate: Mutex::new(()), library: Mutex::new(None), local_models: Mutex::new(local_models::LocalModelsState::default()), local_models_op: Mutex::new(()), local_models_scan_cache: Mutex::new(None), local_models_thinking: Arc::new(Mutex::new(local_models::ActiveThinkingCache::default())), local_chat_bridge, public_pod: Arc::new(Mutex::new(public_pod::PublicPodState::default())), public_pod_op: Arc::new(Mutex::new(())), pod_setup: Arc::new(Mutex::new(public_pod::PodSetupStatus::default())), hardware_cache: Mutex::new(None), scheduler_error: Mutex::new(None),
            #[cfg(windows)]
            owned_job_cleanup: Arc::new(Mutex::new(())),
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            ingress: Mutex::new(None),
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            device_listener: Default::default(),
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            device_relays: Default::default(),
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            device_frontend: Mutex::new(None),
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            skill_comparisons: Mutex::new(None),
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            agent_activations: Mutex::new(None),
            #[cfg(windows)]
            connector_jobs: Mutex::new(None),
            #[cfg(windows)]
            wsl_sessions:Default::default(),
        }
    }

    #[cfg(windows)]
    pub(in crate::service) fn connector_job_service(&self) -> Option<Arc<connections::jobs::NativeConnectorJobService>> {
        self.connector_jobs.lock().ok().and_then(|service| service.clone())
    }

    #[cfg(windows)]
    pub(in crate::service) fn attach_connector_job_service(&self, service: Arc<connections::jobs::NativeConnectorJobService>) -> std::io::Result<()> {
        let (agents, connectors) = self.native_control_roots().map_err(|(_, value)| std::io::Error::other(value.to_string()))?;
        service.validate_binding(&self.host_id, &self.platform_root, &connectors, &agents)?;
        let mut slot = self.connector_jobs.lock().map_err(|_| std::io::Error::other("Connection setup service unavailable"))?;
        if let Some(current) = slot.as_ref() {
            if Arc::ptr_eq(current, &service) { return Ok(()); }
            return Err(std::io::Error::other("Connection setup is already bound to this desktop"));
        }
        *slot = Some(service);
        Ok(())
    }

    pub(super) fn register_activity(&self, id: &str, activity: Arc<crate::native_activity::NativeActivityStore>) -> std::io::Result<()> {
        let registry = self.registry.lock().map_err(|_| std::io::Error::other("Owner registry unavailable"))?;
        let chat = registry.chat(id).map_err(|_| std::io::Error::other("Unknown owner chat"))?;
        let root = registry.chat_resource_root(id).map_err(|_| std::io::Error::other("Unknown chat custody"))?;
        let scope = activity.scope();
        if chat.state == crate::owner_ui_registry::RecordState::Deleted
            || scope.host_id != self.host_id || scope.host_id != chat.host_id
            || scope.agent_id != chat.agent_id || scope.conversation_id != chat.conversation_id
            || root.canonicalize()? != activity.chat_root().canonicalize()? {
            return Err(std::io::Error::other("Activity belongs to another chat"));
        }
        // The map is only an observer cache. Reads recheck chat retirement;
        // never hold owner metadata while publishing its activity handle.
        drop(registry);
        self.activities.lock().map_err(|_| std::io::Error::other("Activity registry unavailable"))?.insert(id.into(), activity);
        Ok(())
    }

    pub(super) fn activity(&self, method: &str, body: &[u8]) -> (u16, Value) {
        if method != "POST" { return (405, json!({"error":"Use POST for activity queries"})); }
        let request: ActivityRequest = match serde_json::from_slice(body) {
            Ok(request) => request,
            Err(_) => return (422, json!({"error":"Invalid chat activity query"})),
        };
        let id = request.chat_id();
        // Recheck retirement on every read, including handles opened before deletion.
        let Ok(registry) = self.registry.lock() else { return (503, json!({"error":"Owner metadata unavailable"})); };
        let in_registry = registry.chat(id).is_ok_and(|chat| chat.state != crate::owner_ui_registry::RecordState::Deleted);
        drop(registry);
        if !in_registry {
            let safe_id = !id.is_empty()
                && id.len() <= 128
                && id == id.trim()
                && !id.starts_with('.')
                && !id.ends_with('.')
                && !id.contains("..")
                && !id.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '%'));
            if self.chat_ingress().is_none()
                && safe_id
                && let Some((_, snap)) = self.local_chat_bridge_read("GET", &format!("/api/chat/{id}"))
            {
                let events = snap["activity"].as_array().cloned().unwrap_or_default();
                let phase = snap["phase"].as_str().unwrap_or("idle");
                let value = match request {
                    ActivityRequest::History { .. } => json!({"events": events, "before": Value::Null, "has_older": false}),
                    ActivityRequest::Changes { .. } | ActivityRequest::Live { .. } => json!({"events": events, "after": snap["activity_sequence"].as_u64().unwrap_or(events.len() as u64), "has_more": false, "phase": phase}),
                    ActivityRequest::Detail { ordinal, .. } => {
                        let row = events.iter().find(|e| e["ordinal"].as_u64() == Some(ordinal));
                        if let Some(row) = row {
                            let fields = vec![
                                json!({"label": "Tool", "value": row["tool"].clone()}),
                                json!({"label": "Status", "value": row["status"].clone()}),
                                json!({"label": "Summary", "value": row["summary"].clone()}),
                            ];
                            json!({"available": true, "fields": fields, "sources": [], "excerpts": []})
                        } else {
                            json!({"available": false, "fields": [], "sources": [], "excerpts": []})
                        }
                    }
                    ActivityRequest::Phase { .. } => json!({"phase": phase, "observer_error": false}),
                };
                return (200, value);
            }
            return (404, json!({"error":"Chat unavailable"}));
        }
        #[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
        let activity=match self.verified_chat_activity(id) {Ok(Some(activity))=>activity,Ok(None)=>return(503,json!({"error":"Chat activity is not attached"})),Err(error)=>return error};
        #[cfg(not(any(windows,all(target_os="linux",feature="native-attached-inference"))))]
        let activity={let Ok(activities)=self.activities.lock()else{return(503,json!({"error":"Chat activity unavailable"}));};let Some(activity)=activities.get(id).cloned()else{return(503,json!({"error":"Chat activity is not attached"}));};activity};
        let result = match request {
            ActivityRequest::History { before, limit, .. } => activity.history(before, limit).and_then(|page| Ok(serde_json::to_value(page)?)),
            ActivityRequest::Changes { after, limit, .. } => activity.changes(after, limit).and_then(|page| Ok(serde_json::to_value(page)?)),
            ActivityRequest::Detail { ordinal, .. } => activity.detail(ordinal),
            ActivityRequest::Live { after, limit, .. } => activity.live_changes(after, limit).and_then(|page| Ok(serde_json::to_value(page)?)),
            ActivityRequest::Phase { .. } => Ok(json!({"phase":activity.phase(), "observer_error":activity.last_error().is_some()})),
        };
        match result {
            Ok(value) => (200, value),
            Err(_) => (422, json!({"error":"Activity source or cursor unavailable"})),
        }
    }

    pub(super) fn binding(&self) -> Value {
        json!({"platform_state_root":self.platform_root, "execution_host_id":self.host_id,"control_state_root":self.control_root})
    }

    pub(super) fn dispatch(&self, method: &str, body: &[u8]) -> (u16, Value) {
        // Serialize metadata lifecycle changes with launch/queue acceptance,
        // never with model generation or tool execution.
        let Ok(_ingress_gate) = self.ingress_gate.lock() else {
            return (503, json!({"error":"Chat lifecycle is unavailable"}));
        };
        let request = if method == "GET" {
            Request::Snapshot {}
        } else if method == "POST" {
            match serde_json::from_slice(body) {
                Ok(request) => request,
                Err(_) => return (422, json!({"error":"Invalid owner metadata request"})),
            }
        } else {
            return (405, json!({"error":"Use GET or POST"}));
        };
        let Ok(mut registry) = self.registry.lock() else {
            return (503, json!({"error":"Owner metadata is temporarily unavailable"}));
        };
        let result: Result<Value, RegistryError> = (|| {
            match request {
                Request::Snapshot {} => Ok(json!({
                    "host_id":self.host_id,
                    "projects":registry.projects(false)?,
                    "chats":registry.chats(false)?,
                })),
                Request::ProjectCreate { id, name, root } => Ok(json!({
                    "project":registry.create_project(NewProject {
                        id, name, root, host_id:self.host_id.clone(), source_project_id:None,
                    })?,
                })),
                Request::ProjectUpdate { id, revision, name, root } => Ok(json!({
                    "project":registry.update_project(&id, revision, &name, &root)?,
                })),
                Request::ProjectRetire { id, revision } => Ok(json!({
                    "project":registry.retire_project(&id, revision)?,
                    "project_files_removed":false,
                })),
                Request::ChatCreate { id, name, agent_id, target, model } => {
                    let target = match target {
                        Target::Project { id } => SelectTarget::Project(id),
                        Target::General { working_directory } => SelectTarget::General(working_directory),
                    };
                    Ok(json!({"chat":registry.create_chat(NewChat {
                        id, name, agent_id, target, model, host_id:self.host_id.clone(),
                        conversation_id:None, created_ms:jiff::Timestamp::now().as_millisecond(),
                    })?}))
                }
                Request::ChatRename { id, revision, name } => match registry.rename_chat(&id, revision, &name) {
                    Ok(chat) => {
                        self.local_chat_bridge.rename_chat(&id, &name);
                        Ok(json!({"chat": chat}))
                    }
                    Err(RegistryError::NotFound) if self.local_chat_bridge.rename_chat(&id, &name) => {
                        Ok(json!({"chat": {"id": id, "name": name, "local_chat_bridge": true}}))
                    }
                    Err(e) => Err(e),
                },
                Request::ChatPreferences { id, revision, preferences } => {
                    let chat=registry.set_chat_preferences(&id, revision, Some(preferences))?;
                    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
                    if let Some(binding)=self.chat_ingress() { binding.coordinator.selection_changed(&chat)?; }
                    Ok(json!({"chat":chat,"applies_at":"next_safe_boundary"}))
                },
                Request::ChatArchive { id, revision, archived } => {
                    let chat=registry.archive_chat(&id, revision, archived)?;
                    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
                    if let Some(binding)=self.chat_ingress() { binding.coordinator.selection_changed(&chat)?; }
                    Ok(json!({"chat":chat}))
                },
                Request::ChatDelete { id, revision } => match registry.delete_chat(&id, revision) {
                    Ok(cleanup) => {
                        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
                        if let Some(binding) = self.chat_ingress() {
                            if let Ok(chat) = registry.chat(&id) {
                                binding.coordinator.retire(&chat)?;
                            }
                        }
                        self.local_chat_bridge.delete_chat(&id);
                        // Drop only the rebuildable live view. Actual core/evidence
                        // cleanup still follows the retained chat cleanup plan.
                        self.activities.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
                        Ok(json!({"cleanup":cleanup,"cleanup_completed":false}))
                    }
                    Err(RegistryError::NotFound) if self.local_chat_bridge.delete_chat(&id) => {
                        Ok(json!({"cleanup": null, "cleanup_completed": true}))
                    }
                    Err(e) => Err(e),
                },
            }
        })();
        match result {
            Ok(value) => (200, value),
            Err(RegistryError::NotFound) => (404, json!({"error":"Owner record not found"})),
            Err(RegistryError::Conflict | RegistryError::Deleted) => (409, json!({
                "error":"Owner record changed or was removed; refresh before editing",
            })),
            Err(RegistryError::Invalid) => (422, json!({"error":"Invalid owner record or folder binding"})),
            // Do not expose native paths, SQL or request contents in transport errors.
            Err(_) => (503, json!({"error":"Owner metadata could not be saved"})),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ActivityRequest {
    History { chat_id: String, before: Option<u64>, limit: usize },
    Changes { chat_id: String, after: u64, limit: usize },
    Detail { chat_id: String, ordinal: u64 },
    Live { chat_id: String, after: u64, limit: usize },
    Phase { chat_id: String },
}
impl ActivityRequest {
    fn chat_id(&self) -> &str {
        match self {
            Self::History { chat_id, .. } | Self::Changes { chat_id, .. }
            | Self::Detail { chat_id, .. } | Self::Live { chat_id, .. }
            | Self::Phase { chat_id } => chat_id,
        }
    }
}
