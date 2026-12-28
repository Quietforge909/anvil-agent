//! Owner Settings projections over the retained connector/slot registries.
//! A configured recipe is not a live model, a measured GPU, or a fit proof.
use super::OwnerApi;
use crate::owner_ui_registry::{ChatRecord, ModelProfileReference, RecordState};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};

#[path = "agent_activation.rs"]
pub(in crate::service) mod activation;
#[cfg(windows)]
#[path = "connections_windows.rs"]
mod windows;
#[cfg(windows)]
#[path="connector_job_transport.rs"]
mod job_transport;
#[cfg(windows)]
#[path="connector_local_transport.rs"]
pub(in crate::service) mod local_transport;
#[cfg(windows)]
#[path="connector_qualification_resources.rs"]
mod qualification_resources;
#[cfg(windows)]
#[path="connector_qualification_model.rs"]
mod qualification_model;
#[cfg(windows)]
#[path="connector_jobs.rs"]
pub(in crate::service) mod jobs;
#[cfg(windows)]
#[path="connector_job_host.rs"]
pub(in crate::service) mod job_host;

type Reply = Result<Value, (u16, Value)>;
fn same_connection_transport(old: &Value, new: &Value) -> bool {
    let mut before = old["configuration"].clone();
    let mut after = new["configuration"].clone();
    if let Some(fields) = before.as_object_mut() { fields.remove("profile"); }
    if let Some(fields) = after.as_object_mut() { fields.remove("profile"); }
    // Rotating SSH credentials does not change the selected inference device.
    if old["kind"] == "ssh" && new["kind"] == "ssh" {
        if let Some(fields) = before.as_object_mut() { fields.remove("key_id"); }
        if let Some(fields) = after.as_object_mut() { fields.remove("key_id"); }
    }
    old["kind"] == new["kind"] && before == after
}
pub(super) fn remote_connection(root:&Path,id:&str)->std::io::Result<bool> {
    let state=crate::connectors::inspect_readonly(root).map_err(std::io::Error::other)?;
    Ok(state.as_ref().and_then(|s|s["connections"].as_array()).and_then(|rows|rows.iter().find(|r|r["id"]==id)).is_some_and(|r|matches!(r["kind"].as_str(),Some("ssh"|"device"))))
}
fn reject(message: &str) -> (u16, Value) {
    (422, json!({"error":message}))
}
fn unavailable(message: &str) -> (u16, Value) {
    (503, json!({"error":message}))
}
fn run_agents(root: &Path, value: Value) -> Reply {
    crate::agents::execute(root, &serde_json::to_vec(&value).map_err(|_| reject("Invalid agent request"))?)
        .map_err(|error| reject(&format!("Agent state rejected this change: {error}")))
}
fn run_connections(root: &Path, value: Value) -> Reply {
    crate::connectors::execute(
        root,
        &serde_json::to_vec(&value).map_err(|_| reject("Invalid connection request"))?,
    )
    .map_err(|error| reject(&format!("Connection state rejected this change: {error}")))
}
fn retain_registry_root(selected: &mut Option<PathBuf>, path: &Path) -> Result<(), (u16, Value)> {
    if !path.is_absolute() {
        return Err(unavailable(
            "Native registry selection requires an absolute retained root",
        ));
    }
    let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
    if selected.as_ref().is_some_and(|current| current != &path) {
        return Err(unavailable(
            "The native roster selects multiple registry authorities; no substitute Settings store was opened",
        ));
    }
    *selected = Some(path);
    Ok(())
}
#[cfg(any(
    windows,
    all(target_os = "linux", feature = "native-attached-inference")
))]
fn native_profile_state(
    host: &str,
    agent: &crate::native_chat_startup::NativeChatStartupAgent,
    connection: &str,
) -> (bool, bool) {
    let inspection = agent
        .launch_authority
        .clone()
        .and_then(|selection| {
            crate::native_launch_authority::NativeLaunchAuthority::select(
                selection,
                host.to_owned(),
                agent.agent_id.clone(),
                connection.to_owned(),
                agent.model.clone(),
            )
            .ok()
        })
        .and_then(|authority| authority.inspect().ok());
    inspection.map_or((false, false), |inspection| match inspection {
            crate::native_launch_authority::NativeLaunchInspection::Registered(row) => {
                (row.enabled, row.verified)
            }
            crate::native_launch_authority::NativeLaunchInspection::OwnerDefault(_) => (true, true),
            crate::native_launch_authority::NativeLaunchInspection::Qualification(_) => (false, false),
        })
}
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
fn native_profile_usable(host: &str, agent: &crate::native_chat_startup::NativeChatStartupAgent, connection: &str) -> bool {
    native_profile_state(host, agent, connection).0
}
#[derive(Clone)]
struct ChatExecution {
    agent_id: String,
    connection_id: String,
    model: ModelProfileReference,
    config_hash: Option<local_ai_core::Sha256Digest>,
}
#[derive(Clone)]
struct Profile {
    agent_id: String,
    connection_id: String,
    gpu: String,
    model: ModelProfileReference,
    usable: bool,
    verified: bool,
    config_hash: Option<local_ai_core::Sha256Digest>,
}
/// Saved slot/qualification metadata, not a fresh executable or transport probe.
fn retain_registry_profiles(root:&Path,profiles:&mut Vec<Profile>)->Result<(),(u16,Value)> {
    let snapshot=crate::agents::inspect_readonly(root).map_err(|error|unavailable(&format!("Saved slot metadata unavailable: {error}")))?;
    for row in snapshot.as_ref().and_then(|value|value["agents"].as_array()).into_iter().flatten() {
        let Some(id)=row["id"].as_str()else{continue};
        let Some(connection)=row["connection_id"].as_str()else{continue};
        let Some(profile)=row["profile"].as_str()else{continue};
        let Some(context)=row["context_tokens"].as_u64().and_then(|n|u32::try_from(n).ok())else{continue};
        let hash=row["config_hash"].as_str().and_then(|value|value.parse().ok());
        let manifest=profiles.iter().find(|p|p.agent_id==id&&p.connection_id==connection&&p.model.profile_id==profile&&p.model.context_tokens==context&&p.config_hash==hash).and_then(|p|p.model.manifest_sha256);
        profiles.retain(|p|p.agent_id!=id);
        let verified=row["verified"]==true;
        profiles.push(Profile{agent_id:id.into(),connection_id:connection.into(),gpu:row["gpu"].as_str().unwrap_or("default").into(),model:ModelProfileReference{profile_id:profile.into(),context_tokens:context,manifest_sha256:manifest},usable:row["enabled"]==true,verified,config_hash:hash});
    }
    Ok(())
}
struct Context {
    coordinator: Option<Arc<crate::native_chat_coordinator::NativeChatCoordinator>>,
    control_root: PathBuf,
    agent_registry_root: Option<PathBuf>,
    connector_registry_root: Option<PathBuf>,
    profiles: Vec<Profile>,
    chats: Vec<ChatRecord>,
    busy: BTreeSet<String>,
    busy_slots:BTreeSet<String>,
    executions: BTreeMap<String, ChatExecution>,
    roles: BTreeMap<String, String>,
    activation: Option<Arc<activation::NativeAgentActivationService>>,
    #[cfg(windows)]
    jobs:Option<Arc<jobs::NativeConnectorJobService>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    id: String,
    connection_id: String,
    gpu: String,
    profile: String,
    context_tokens: u32,
    role: String,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum AgentRequest {
    Catalog { connection_id: String },
    Save { agent: Slot },
    Remove { id: String },
    Enable { id: String, enabled: bool },
    Assess { ids: Vec<String> },
    Estimate { agents: Vec<Value>, #[serde(default = "default_planning_reserve")] reserve_mib: u64 },
    Apply { ids: Vec<String>, #[serde(default)] reserve_mib: Option<u64> },
    Validate { ids: Vec<String> },
    Capacity { ids: Vec<String> },
    UseCapacity { job_id: String, count: u32 },
    Cancel { job_id: String },
    Resume { job_id: String },
}
fn default_planning_reserve() -> u64 { 1024 }
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ConnectionRequest {
    Discover {},
    Save {
        connection: Value,
        #[serde(default)]
        ssh_command: String,
        #[serde(default)]
        api_key: String,
    },
    Role {
        id: String,
        role: String,
    },
    Remove {
        id: String,
    },
    Probe {
        id: String,
    },
    InspectDraft {
        id: String,
        ssh_command: String,
        key_id: String,
    },
    Setup {
        id: String,
    },
    ResumeSetup {
        id: String,
    },
    CancelSetup {
        id: String,
    },
    PeerRole {
        chat_id: String,
        role: String,
    },
    HideSession {
        chat_id: String,
    },
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum KeyRequest {
    Create { name: String },
    Import { name: String, private_key: String },
    Remove { id: String },
}
#[cfg(windows)]
fn enable_setup_cohort(snapshot:&Value,target:&Value)->std::result::Result<Vec<jobs::NativeConnectorSelectedSlot>,(u16,Value)> {
    snapshot["agents"].as_array().ok_or_else(||reject("Saved agent registry is unavailable"))?.iter()
        .filter(|row|row["id"]==target["id"]||(row["enabled"]==true&&row["connection_id"]==target["connection_id"]&&row["gpu"]==target["gpu"]))
        .map(|row|Ok(jobs::NativeConnectorSelectedSlot{id:row["id"].as_str().ok_or_else(||reject("Saved agent ID is absent"))?.into(),config_hash:row["config_hash"].as_str().and_then(|v|v.parse().ok()).ok_or_else(||reject("Saved agent configuration identity is absent"))?})).collect()
}
#[cfg(windows)]
fn start_qualification_for_registry(
    service:&Arc<jobs::NativeConnectorJobService>,root:&Path,ids:Vec<String>,
    purpose:crate::native_launch_authority::qualification::NativeQualificationPurpose,
)->Reply {
        if ids.is_empty()||ids.len()>64||ids.iter().collect::<BTreeSet<_>>().len()!=ids.len(){return Err(reject("Select distinct saved slots to qualify"));}
        let slots=crate::agents::inspect_readonly(root).map_err(|e|reject(&e.to_string()))?.unwrap_or_else(||json!({"agents":[]}));let mut groups:BTreeMap<String,Vec<jobs::NativeConnectorSelectedSlot>>=BTreeMap::new();
        for id in ids {
            let row=slots["agents"].as_array().and_then(|r|r.iter().find(|r|r["id"]==id)).ok_or_else(||reject("Selected slot is no longer saved"))?;
            let connection=row["connection_id"].as_str().ok_or_else(||reject("Saved slot connection is absent"))?;
            let hash=row["config_hash"].as_str().and_then(|s|s.parse().ok()).ok_or_else(||reject("Saved slot configuration hash is absent"))?;
            groups.entry(connection.into()).or_default().push(jobs::NativeConnectorSelectedSlot{id,config_hash:hash});
        }
        let mut accepted=vec![];
        for (connection,slots) in groups {
            match service.start(&connection,purpose.clone(),slots) {
                Ok(job)=>accepted.push(job),
                Err(error)=>return Err((409,json!({"error":error.to_string(),"accepted_jobs":accepted}))),
            }
        }
        Ok(json!({"jobs":accepted,"message":if matches!(purpose,crate::native_launch_authority::qualification::NativeQualificationPurpose::Setup){"Selected model allocation setup is queued; no task or qualification test was started"}else{"Optional task validation is queued"}}))
}

impl Context {
    fn agent_root(&self) -> PathBuf {
        self.agent_registry_root
            .clone()
            .unwrap_or_else(|| self.control_root.join("agents"))
    }
    fn connector_root(&self) -> PathBuf {
        self.connector_registry_root
            .clone()
            .unwrap_or_else(|| self.control_root.join("connectors"))
    }
    fn slots(&self) -> Reply {
        crate::agents::inspect_readonly(&self.agent_root())
            .map(|value| value.unwrap_or_else(|| json!({"agents":[]})))
            .map_err(|_| unavailable("Saved agent registry could not be observed"))
    }
    fn connections(&self) -> Reply {
        // The retained list transaction supplies keys and jobs as well as rows.
        // No discovery, credential access, transport, or model start occurs here.
        run_connections(&self.connector_root(), json!({"action":"list"}))
    }
    fn slot_snapshot(&self) -> Reply {
        let mut value = self.slots()?;
        #[cfg(windows)]
        if let Some(jobs)=&self.jobs{value["setup_errors"]=jobs.source_problems().map_err(|e|unavailable(&format!("Saved setup diagnostics unavailable: {e}")))?;}
        let rows = value["agents"]
            .as_array_mut()
            .ok_or_else(|| unavailable("Invalid saved agent registry"))?;
        let reserved = rows
            .iter()
            .filter_map(|row| row["id"].as_str().map(str::to_owned))
            .chain(self.profiles.iter().map(|p| p.agent_id.clone()))
            .collect::<BTreeSet<_>>();
        rows.retain(|row| row["temporary"] != true);
        for row in rows {
            let id = row["id"].as_str().unwrap_or("").to_owned();
            let pending = self
                .agent_root()
                .join("capacity-pending")
                .join(format!("{id}.json"))
                .try_exists()
                .map_err(|_| unavailable("Retained capacity selection could not be observed"))?;
            let retained=self.chats.iter().filter_map(|chat| {
                let execution = self.executions.get(&chat.id)?;
                (execution.agent_id == id && chat.state != RecordState::Deleted).then(|| json!({
                    "chat_id":chat.id,"name":chat.name,"model":execution.model,"config_hash":execution.config_hash,
                    "logical_agent_id":chat.agent_id,"execution_agent_id":execution.agent_id,
                    "role":self.roles.get(&chat.id),"active":self.busy.contains(&chat.id),
                    "phase":if self.busy.contains(&chat.id){"working"}else{"configured"}}))
            }).collect::<Vec<_>>();
            let busy = self.busy_slots.contains(&id)||retained.iter().any(|chat| chat["active"] == true);
            let configured = self.profiles.iter().any(|profile| {
                profile.agent_id == id
                    && profile.connection_id == row["connection_id"]
                    && profile.gpu == row["gpu"]
                    && profile.model.profile_id == row["profile"]
                    && profile.model.context_tokens as u64 == row["context_tokens"]
            });
            row["state"] = json!(if busy {
                "working"
            } else if row["enabled"] == true {
                "configured"
            } else {
                "disabled"
            });
            row["retained_chats"] = json!(retained);
            row["can_edit"] = json!(!busy);
            row["runtime_configured"] = json!(configured);
            row["runtime_verified"] = json!(self.profiles.iter().any(|p| p.agent_id == id && p.verified && p.config_hash.map(|h|json!(h)) == row.get("config_hash").cloned()));
            row["capacity_pending"] = json!(pending);
        }
        value["reserved_ids"] = json!(reserved);
        value["jobs"] = match &self.activation {
            Some(service) => service
                .snapshot()
                .map_err(|_| unavailable("Native activation state could not be verified"))?["jobs"]
                .clone(),
            None => json!([]),
        };
        #[cfg(windows)]
        if let Some(service)=&self.jobs {
            let capacity=service.capacity_jobs().map_err(|e|unavailable(&e.to_string()))?;
            value["jobs"].as_array_mut().ok_or_else(||unavailable("Native jobs projection unavailable"))?.extend(capacity);
        }
        value["execution_ready"] = json!(self.profiles.iter().any(|profile| profile.usable));
        value["setup_available"] =
            match &self.activation {
                Some(service) => {
                    service
                        .snapshot()
                        .map_err(|_| unavailable("Native activation state could not be verified"))?
                        ["setup_available"]
                        .clone()
                }
                None => json!(false),
            };
        value["legacy_setup_history_retained"] = json!(
            self.agent_root()
                .join("jobs")
                .try_exists()
                .map_err(|_| unavailable("Retained setup history could not be observed"))?
        );
        value["jobs_source"] = json!("native_workers_only");
        value["minimum_context"] = json!(74 * 1024);
        value["inference_started"] = json!(false);
        Ok(value)
    }
    fn connection_snapshot(&self) -> Reply {
        let mut value = self.connections()?;
        #[cfg(windows)]
        if let Some(jobs)=&self.jobs{value["setup_errors"]=jobs.source_problems().map_err(|error|unavailable(&format!("Saved setup diagnostics unavailable: {error}")))?;}
        let local_choices = self.local_model_choices()?;
        let jobs = value["jobs"].as_array().cloned().unwrap_or_default();
        #[cfg(windows)]
        let mut profiles=match &self.jobs {Some(jobs)=>jobs.setup_model_choices().map_err(|error|unavailable(&format!("Saved setup profile metadata unavailable: {error}")))?,None=>vec![]};
        #[cfg(not(windows))]
        let mut profiles=vec![];
        for connection in value["connections"]
            .as_array_mut()
            .ok_or_else(|| unavailable("Invalid connection registry"))?
        {
            let id = connection["id"].as_str().unwrap_or("");
            let selected = self
                .profiles
                .iter()
                .filter(|profile| profile.connection_id == id)
                .collect::<Vec<_>>();
            for profile in &selected {
                if !profiles.iter().any(|row: &Value| {
                    row["id"] == profile.model.profile_id && row["kind"] == connection["kind"]
                }) {
                    profiles.push(json!({"id":profile.model.profile_id,"name":profile.model.profile_id,"kind":connection["kind"]}));
                }
            }
            let sessions=self.chats.iter().filter_map(|chat| {
                let execution = self.executions.get(&chat.id)?;
                (chat.state != RecordState::Deleted && execution.connection_id == id).then(|| json!({
                    "chat_id":chat.id,"name":chat.name,"peer_id":chat.agent_id,"execution_agent_id":execution.agent_id,
                    "model":execution.model,"role":self.roles.get(&chat.id),"active":self.busy.contains(&chat.id),
                    "phase":if self.busy.contains(&chat.id){"working"}else{"configured"},"state":"configured"}))
            }).collect::<Vec<_>>();
            let job = jobs.iter().find(|job| job["connection_id"] == id).cloned();
            // Kept evidence is displayed; old ready jobs never become current
            // runner/model qualification simply because a service is listening.
            connection["status"] = json!(if sessions.iter().any(|chat| chat["active"] == true) {
                "working"
            } else {
                "configured"
            });
            connection["model"] = json!(
                selected
                    .first()
                    .map(|p| p.model.profile_id.as_str())
                    .unwrap_or("Choose a profile")
            );
            connection["can_chat"] =
                json!(selected.iter().any(|profile| profile.usable) && connection["kind"] != "api");
            connection["agents"] = json!(sessions);
            connection["job"] = job
                .map(|mut job| {
                    job["current_runner_verified"] = json!(false);
                    job
                })
                .unwrap_or(Value::Null);
            connection["transport_online"] = Value::Null;
            #[cfg(windows)]
            let local_setup = self.jobs.is_some() && connection["kind"] == "local"
                && local_choices.iter().any(|choice| ["profile","distro","device_identity","windows_gpu_id","gpu"].iter()
                    .all(|key| choice["configuration"][key] == connection["configuration"][key]));
            #[cfg(not(windows))]
            let local_setup = false;
            connection["setup_available"] = json!(local_setup || connection["kind"]=="device");
        }
        let managers = self.chats.iter().filter(|chat| chat.state != RecordState::Deleted && self.roles.get(&chat.id).is_some_and(|role| role == "manager"))
            .map(|chat| json!({"chat_id":chat.id,"peer_id":chat.agent_id,"name":chat.name,"state":if self.busy.contains(&chat.id){"online"}else{"configured"}})).collect::<Vec<_>>();
        value["managers"] = json!({"state":if managers.is_empty(){"none_configured"}else if managers.iter().any(|m|m["state"]=="online"){"online"}else{"configured"},"agents":managers});
        value["profiles"] = json!(profiles);
        value["local_model_choices"] = json!(local_choices);
        value["key_custody_available"] = json!(cfg!(windows));
        value["inference_started"] = json!(false);
        Ok(value)
    }
    fn local_model_choices(&self) -> Result<Vec<Value>, (u16, Value)> {
        #[cfg(windows)]
        if let Some(jobs) = &self.jobs {
            return jobs.local_model_choices()
                .map_err(|error| unavailable(&format!("Selected local setup metadata could not be verified: {error}")));
        }
        Ok(Vec::new())
    }
    fn catalog(&self, connection_id: &str) -> Reply {
        let connections = self.connections()?;
        let connection = connections["connections"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == connection_id))
            .ok_or_else(|| reject("Select a saved connection"))?;
        if connection["kind"] == "local" {
            let choices = self.local_model_choices()?;
            if let Some(choice) = choices.iter().find(|choice| {
                ["profile", "distro", "device_identity", "windows_gpu_id", "gpu"].iter()
                    .all(|key| choice["configuration"][key] == connection["configuration"][key])
            }) {
                return Ok(json!({"connection_id":connection_id,"kind":"local",
                    "gpus":[{"id":choice["configuration"]["device_identity"],"name":choice["device_name"],
                        "profiles":[{"id":choice["configuration"]["profile"],"name":choice["name"],
                            "installed":true,"minimum_context":choice["minimum_context"],
                            "context_ceiling":choice["context_ceiling"],"default_context":choice["default_context"],
                            "manifest_sha256":choice["manifest_sha256"],"context_editable":true}],
                        "free_mib":null,"vram_mib":null,"telemetry_available":false}],
                    "ram_mib":null,"ram_free_mib":null,"telemetry_available":false,
                    "inference_started":false,"source":"trusted_native_local_setup_catalog",
                    "message":"Saved local model-host selection; Setup/Validate measures actual readiness and fit"}));
            }
        }
        let mut devices = BTreeMap::<String, Vec<Value>>::new();
        for profile in self
            .profiles
            .iter()
            .filter(|profile| profile.connection_id == connection_id)
        {
            let choices = devices.entry(profile.gpu.clone()).or_default();
            if !choices.iter().any(|p| p["id"] == profile.model.profile_id) {
                let mut entry=json!({"id":profile.model.profile_id,"name":profile.model.profile_id,
                    "installed":true,"minimum_context":profile.model.context_tokens,"context_ceiling":profile.model.context_tokens,
                    "manifest_sha256":profile.model.manifest_sha256,"context_editable":false});
                #[cfg(windows)]
                if let Some(bounds)=self.jobs.as_ref().map(|jobs|jobs.slot_profile_bounds(connection,&profile.model.profile_id,&profile.gpu)).transpose().map_err(|e|unavailable(&e.to_string()))?.flatten() {
                    for (key,value) in bounds.as_object().into_iter().flatten(){entry[key]=value.clone();}
                }
                choices.push(entry);
            }
        }
        Ok(
            json!({"connection_id":connection_id,"kind":connection["kind"],
            "gpus":devices.into_iter().map(|(id,profiles)|json!({"id":id,"name":id,"profiles":profiles,
                "free_mib":null,"vram_mib":null,"telemetry_available":false})).collect::<Vec<_>>(),
            "ram_mib":null,"ram_free_mib":null,"telemetry_available":false,"inference_started":false,
            "source":"verified_native_startup","message":"Exact retained profiles; live GPU memory observation is unavailable"}),
        )
    }
    fn ensure_idle_agent(&self, id: &str) -> Result<(), (u16, Value)> {
        if self.busy_slots.contains(id)||self
            .chats
            .iter()
            .any(|chat| self.busy.contains(&chat.id) && self.executions.get(&chat.id).is_some_and(|execution| execution.agent_id == id))
        {
            return Err((
                409,
                json!({"error":"Stop this agent's active chat before changing its allocation"}),
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    fn start_qualification(&self,ids:Vec<String>,purpose:crate::native_launch_authority::qualification::NativeQualificationPurpose)->Reply {
        let service=self.jobs.as_ref().ok_or_else(||unavailable("The native full-platform qualification worker is not attached; no model was started"))?;
        start_qualification_for_registry(service,&self.agent_root(),ids,purpose)
    }
    fn agent_action(&self, request: AgentRequest) -> Reply {
        match request {
            AgentRequest::Catalog { connection_id } => self.catalog(&connection_id),
            AgentRequest::Save { mut agent } => {
                self.ensure_idle_agent(&agent.id)?;
                if self.activation.as_ref().is_some_and(|a|a.pending_removal(&agent.id).unwrap_or(true)){return Err((409,json!({"error":"This slot has a retained removal in progress; settle it before saving another allocation"})));}
                let mut supported=false;
                #[cfg(windows)]
                if let Some(jobs)=&self.jobs {
                    let connections=self.connections()?;
                    let connection=connections["connections"].as_array().and_then(|rows|rows.iter().find(|row|row["id"]==agent.connection_id)).ok_or_else(||reject("Select a saved model-host connection"))?;
                    if let Some(gpu)=jobs.validate_slot_draft(connection,&agent.profile,&agent.gpu,agent.context_tokens).map_err(|e|(422,json!({"error":e.to_string()})))? {agent.gpu=gpu;supported=true;}
                }
                if !supported&&!self.profiles.iter().any(|p| {
                    p.connection_id == agent.connection_id
                        && p.gpu == agent.gpu
                        && p.model.profile_id == agent.profile
                        && p.model.context_tokens == agent.context_tokens
                }) {
                    return Err(reject(
                        "Select a trusted registered model/device and supported context; this draft must qualify before activation",
                    ));
                }
                let configuration=json!({"id":agent.id,"connection_id":agent.connection_id,"gpu":agent.gpu,"profile":agent.profile,"context_tokens":agent.context_tokens,"role":agent.role});
                crate::agents::validate_slot_configuration(&configuration).map_err(|e|(422,json!({"error":e})))?;
                let before=self.slots()?;
                if before["agents"].as_array().is_some_and(|rows|rows.iter().any(|row|row["id"]==agent.id&&row["enabled"]==true)) {
                    self.activation.as_ref().ok_or_else(||unavailable("Exact activation cleanup is required before changing an enabled slot"))?.disable(&agent.id).map_err(|e|(409,json!({"error":e.to_string()})))?;
                }
                let saved=run_agents(
                    &self.agent_root(),
                    json!({"action":"save","agent":configuration}),
                )?;
                let hash=crate::agents::slot_configuration_identity(&configuration).map_err(|e|(422,json!({"error":e})))?;
                if !before["agents"].as_array().is_some_and(|rows|rows.iter().any(|row|row["id"]==agent.id&&row["config_hash"]==json!(hash))) {
                    crate::agents::invalidate_configurations(&self.agent_root(),&[(agent.id,hash)],"owner allocation draft").map_err(|e|(409,json!({"error":e})))?;
                }
                Ok(saved)
            }
            AgentRequest::Remove { id } => {
                if let Some(actor)=&self.activation{return actor.request_removal(vec![id],None).map_err(|e|(409,json!({"error":e.to_string()})));}
                self.ensure_idle_agent(&id)?;
                run_agents(&self.agent_root(), json!({"action":"remove","id":id}))
            }
            AgentRequest::Enable { id, enabled } => {
                if enabled&&self.activation.as_ref().is_some_and(|service|service.disable_pending(&id).unwrap_or(true)){return Err(reject("This agent is settling an owner Disable; enable it after Stop settles"));}
                if enabled{self.ensure_idle_agent(&id)?;}
                let slots=self.slots()?;
                let row=slots["agents"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==id)).ok_or_else(||reject("Select a current saved agent configuration"))?;
                if remote_connection(&self.connector_root(),row["connection_id"].as_str().unwrap_or("")).map_err(|_|unavailable("Saved connector unavailable"))? {
                    let _disable=if !enabled{self.activation.as_ref().map(|service|service.begin_disable(&id)).transpose().map_err(|error|reject(&error.to_string()))?}else{None};
                    // SSH setup owns the remote model and its tunnel. Enabling
                    // a measured slot changes its lease eligibility, not the
                    // local model-service actor or the shared remote process.
                    let mut result=run_agents(&self.agent_root(),json!({"action":"enable","id":id,"enabled":enabled}))?;
                    if enabled&&self.activation.as_ref().is_some_and(|service|service.disable_pending(&id).unwrap_or(true)){
                        run_agents(&self.agent_root(),json!({"action":"enable","id":id,"enabled":false}))?;
                        return Err(reject("Owner Disable won a concurrent Enable; retry after Stop settles"));
                    }
                    if !enabled {
                        match &self.activation{
                            Some(service)=>match service.stop_agent_work(&id){Ok(settled)=>{result["work_settled"]=json!(settled);result["cleanup_pending"]=json!(!settled);},Err(error)=>{result["work_settled"]=json!(false);result["cleanup_pending"]=json!(true);result["stop_error"]=json!(error.to_string());}},
                            None=>{result["work_settled"]=json!(false);result["cleanup_pending"]=json!(true);result["stop_error"]=json!("Native worker stop bridge is unavailable; agent eligibility is disabled");}
                        }
                    }
                    return Ok(result);
                }
                if let Some(service)=&self.activation{
                    if enabled{
                        let slots=self.slots()?;let row=slots["agents"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==id)).ok_or_else(||reject("Select a current saved agent configuration"))?;
                        let hash=row["config_hash"].as_str().and_then(|hash|hash.parse().ok()).ok_or_else(||reject("Saved agent configuration identity is absent"))?;
                        #[cfg(windows)]
                        if service.needs_owner_setup(&id,hash).map_err(|e|unavailable(&e.to_string()))? {
                            let jobs=self.jobs.as_ref().ok_or_else(||unavailable("Model-host setup is not attached"))?;
                            let cohort=enable_setup_cohort(&slots,row)?;
                            let requested=jobs::NativeConnectorSelectedSlot{id:id.clone(),config_hash:hash};
                            let mut accepted=jobs.start_enabling(row["connection_id"].as_str().ok_or_else(||reject("Saved connection is absent"))?,cohort,requested).map_err(|e|(409,json!({"error":e.to_string()})))?;
                            accepted["message"]=json!("Preparing the saved model allocation, then enabling this agent; no task was submitted");
                            return Ok(accepted);
                        }
                        return service.enqueue(&id,hash).map_err(|error|unavailable(&format!("Native activation could not accept this slot: {error}")));
                    }
                    #[cfg(windows)]
                    if let Some(jobs)=&self.jobs {
                        jobs.cancel_pending_enable(&id).map_err(|e|reject(&e.to_string()))?;
                    }
                    return service.disable(&id).map_err(|error|reject(&format!("The selected native agent could not be disabled: {error}")));
                }
                if enabled {
                    return Err(unavailable(
                        "Native model-service activation is not attached; this slot remains disabled",
                    ));
                }
                run_agents(
                    &self.agent_root(),
                    json!({"action":"enable","id":id,"enabled":false}),
                )
            }
            AgentRequest::Estimate { agents, reserve_mib } => {
                #[cfg(windows)]
                {
                    if agents.is_empty() || agents.len()>64 { return Err(reject("Choose 1–64 agents")); }
                    let mut catalogs=Vec::new();
                    let mut seen=BTreeSet::new();
                    for agent in &agents {
                        let id=agent["connection_id"].as_str().ok_or_else(||reject("Choose an inference connection"))?;
                        if seen.insert(id.to_owned()) { catalogs.push(self.catalog(id)?); }
                    }
                    self.jobs.as_ref().ok_or_else(||unavailable("Native allocation planner is not attached"))?
                        .estimate_capacity(&agents,reserve_mib,&catalogs).map_err(|e|reject(&e.to_string()))
                }
                #[cfg(not(windows))]
                { let _=(agents,reserve_mib); Err(unavailable("Native allocation planning is not attached on this host")) }
            }
            AgentRequest::Assess { ids } => {
                #[cfg(windows)]
                {return self.jobs.as_ref().ok_or_else(||unavailable("Native capacity worker is not attached"))?.assess_capacity(&ids).map_err(|e|reject(&e.to_string()));}
                #[cfg(not(windows))]
                {let _=ids;Err(unavailable("Native capacity measurement is not attached on this host"))}
            }
            AgentRequest::Validate { ids } => {
                #[cfg(windows)]
                {return self.start_qualification(ids,crate::native_launch_authority::qualification::NativeQualificationPurpose::Validate);}
                #[cfg(not(windows))]
                {let _=ids;Err(unavailable("Native full-platform qualification is not attached on this host"))}
            }
            AgentRequest::Apply { ids, reserve_mib } => {
                #[cfg(windows)]
                {for id in &ids {self.ensure_idle_agent(id)?;}
                 if let Some(amount)=reserve_mib {self.jobs.as_ref().ok_or_else(||unavailable("Model-host setup is not attached"))?.save_capacity_reserve(&ids,amount).map_err(|e|reject(&e.to_string()))?;}
                 return self.start_qualification(ids,crate::native_launch_authority::qualification::NativeQualificationPurpose::Setup);}
                #[cfg(not(windows))]
                {let _=(ids,reserve_mib);Err(unavailable("Model-host setup is not attached"))}
            }
            AgentRequest::Capacity { ids } => {
                #[cfg(windows)]
                {return self.jobs.as_ref().ok_or_else(||unavailable("Native capacity worker is not attached"))?.start_capacity_campaign(ids).map_err(|e|reject(&e.to_string()));}
                #[cfg(not(windows))]
                {let _=ids;Err(unavailable("Native full-platform capacity qualification is not attached on this host"))}
            }
            AgentRequest::UseCapacity { job_id, count } => {
                #[cfg(windows)]
                {let service=self.jobs.as_ref().ok_or_else(||unavailable("Native capacity worker is not attached"))?;
                 let jobs=service.capacity_jobs().map_err(|e|reject(&e.to_string()))?;
                 if let Some(ids)=jobs.iter().find(|j|j["id"]==job_id).and_then(|j|j["ids"].as_array()){for id in ids{self.ensure_idle_agent(id.as_str().unwrap_or(""))?;}}
                 return service.use_capacity(&job_id,count).map_err(|e|reject(&e.to_string()));}
                #[cfg(not(windows))]
                {let _=(job_id,count);Err(unavailable("Native capacity selection is not attached on this host"))}
            }
            AgentRequest::Cancel { job_id } => {
                if self.activation.as_ref().is_some_and(|s|s.contains_removal(&job_id)){return Err(reject("Removal has already retained exact cleanup intent; retry it to reconcile, rather than undoing completed effects"));}
                #[cfg(windows)]
                if let Some(service)=&self.jobs {if service.contains_job(&job_id)||service.contains_capacity_campaign(&job_id){return service.cancel(&job_id).map_err(|error|(409,json!({"error":error.to_string()})));}}
                if let Some(service)=&self.activation{return service.cancel(&job_id).map_err(|_|reject("This retained activation could not be cancelled; refresh its current state"));}
                Err(reject(
                    "No native agent setup worker is attached; no cancellation was claimed",
                ))
            }
            AgentRequest::Resume {job_id}=> {
                if let Some(service)=&self.activation {if service.contains_removal(&job_id){return service.resume_removal(&job_id).map_err(|e|reject(&e.to_string()));}}
                #[cfg(windows)]
                if let Some(service)=&self.jobs {if service.contains_job(&job_id)||service.contains_capacity_campaign(&job_id){return service.resume(&job_id).map_err(|error|(409,json!({"error":error.to_string()})));}}
                match &self.activation{
                Some(service)=>service.resume(&job_id).map_err(|_|reject("This retained activation could not resume; its operation and effects were preserved")),
                None=>Err(unavailable("No native agent activation worker is attached")),
            }},
        }
    }
    fn connection_action(&self, request: ConnectionRequest) -> Reply {
        match request {
            ConnectionRequest::Discover {} => {
                let mut snapshot = self.connection_snapshot()?;
                snapshot["message"] = json!(
                    "Refreshed saved native connections and exact retained profiles. No model was started."
                );
                Ok(snapshot)
            }
            ConnectionRequest::Role { id, role } => run_connections(
                &self.connector_root(),
                json!({"action":"role","id":id,"role":role}),
            ),
            ConnectionRequest::Save {
                mut connection,
                ssh_command,
                api_key,
            } => {
                if !api_key.is_empty() || connection["kind"] == "api" {
                    return Err(unavailable(
                        "Native provider credential custody and API inference are not attached; no credentials were saved",
                    ));
                }
                if connection["kind"] == "ssh" {
                    let parsed = run_connections(
                        &self.connector_root(),
                        json!({"action":"parse_ssh","command":ssh_command}),
                    )?;
                    let cfg = connection["configuration"]
                        .as_object_mut()
                        .ok_or_else(|| reject("Use a connection configuration"))?;
                    for key in ["user", "host", "port"] {
                        cfg.insert(key.into(), parsed[key].clone());
                    }
                }
                let id = connection["id"]
                    .as_str()
                    .ok_or_else(|| reject("Use a connection identity"))?;
                if self.activation.as_ref().is_some_and(|s|s.connection_removal_pending(id).unwrap_or(true)){return Err(reject("Connection removal cleanup is still pending; retry its retained operation before replacing it"));}
                let previously_removed=self.activation.as_ref().map(|s|s.connection_removal(id)).transpose().map_err(|e|reject(&e.to_string()))?.flatten().is_some_and(|r|r["metadata_removed"]==true);
                if !previously_removed && self.profiles.iter().any(|p| p.connection_id == id) {
                    let current = self.connections()?;
                    if current["connections"]
                        .as_array()
                        .and_then(|rows| rows.iter().find(|row| row["id"] == id))
                        .is_none_or(|old| {
                            !same_connection_transport(old, &connection)
                        })
                    {
                        return Err((
                            409,
                            json!({"error":"This connection belongs to the retained runtime; select a newly verified startup profile before changing its endpoint"}),
                        ));
                    }
                }
                run_connections(
                    &self.connector_root(),
                    json!({"action":"save","connector":connection}),
                )
            }
            ConnectionRequest::Remove { id } => {
                if let Some(actor)=&self.activation {
                    let connections=self.connections()?;
                    let connection=connections["connections"].as_array().and_then(|rows|rows.iter().find(|row|row["id"]==id));
                    if connection.is_none(){if let Some(existing)=actor.connection_removal(&id).map_err(|e|unavailable(&e.to_string()))? {return Ok(existing);}}
                    let expected=connection.map(crate::connectors::configuration_identity).transpose().map_err(|e|unavailable(&e))?.unwrap_or_else(||local_ai_core::Sha256Digest::hash(b"already absent connection"));
                    return actor.request_removal(vec![],Some(crate::native_owner_retirement::ConnectionSelection{id,config_hash:expected})).map_err(|e|(409,json!({"error":e.to_string()})));
                }
                if self.profiles.iter().any(|p| p.connection_id == id) {
                    return Err((
                        409,
                        json!({"error":"This connection is selected by the native runtime; detach its retained profile before removing it"}),
                    ));
                }
                let slots = self.slots()?;
                if slots["agents"]
                    .as_array()
                    .is_some_and(|rows| rows.iter().any(|row| row["connection_id"] == id))
                {
                    return Err((
                        409,
                        json!({"error":"Remove this connection's disabled slots first; saved chats remain preserved"}),
                    ));
                }
                run_connections(&self.connector_root(), json!({"action":"remove","id":id}))
            }
            ConnectionRequest::Probe { id } => {
                let list = self.connections()?;
                let connection = list["connections"]
                    .as_array()
                    .and_then(|rows| rows.iter().find(|row| row["id"] == id))
                    .ok_or_else(|| reject("Select a saved connection"))?;
                if connection["kind"] == "local" {
                    return Ok(
                        json!({"probe":self.catalog(&id)?,"checked_ms":jiff::Timestamp::now().as_millisecond()}),
                    );
                }
                self.ssh_probe(&id, &connection["configuration"])
            }
            ConnectionRequest::InspectDraft {
                id,
                ssh_command,
                key_id,
            } => {
                let mut configuration = run_connections(
                    &self.connector_root(),
                    json!({"action":"parse_ssh","command":ssh_command}),
                )?;
                if configuration["user"] != "root"
                    || configuration["host"]
                        .as_str()
                        .is_some_and(|host| host.contains(':'))
                {
                    return Err(reject(
                        "Use a root SSH connection with a DNS name or IPv4 address",
                    ));
                }
                configuration["key_id"] = json!(key_id);
                self.ssh_probe(&id, &configuration)
            }
            ConnectionRequest::Setup { id } => {
                #[cfg(windows)]
                if let Some(service)=&self.jobs {
                    return service.start(&id,crate::native_launch_authority::qualification::NativeQualificationPurpose::Setup,vec![])
                        .map_err(|error|(409,json!({"error":error.to_string()})));
                }
                let _=id;Err(unavailable("The native connector setup worker is not attached; nothing was installed"))
            }
            ConnectionRequest::ResumeSetup { id } => {
                #[cfg(windows)]
                if let Some(service)=&self.jobs {return service.resume_connection(&id).map_err(|error|(409,json!({"error":error.to_string()})));}
                let _=id;Err(unavailable("The native connector setup worker is not attached; retained work was preserved"))
            }
            ConnectionRequest::CancelSetup { id } => {
                #[cfg(windows)]
                if let Some(service)=&self.jobs {return service.cancel_connection(&id).map_err(|error|(409,json!({"error":error.to_string()})));}
                let _=id;Err(unavailable("The native connector setup worker is not attached; no process cancellation was claimed"))
            }
            ConnectionRequest::PeerRole { chat_id, role } => {
                let _ = (chat_id, role);
                Err(reject(
                    "Change the saved agent slot role; native chat routes retain their original communication identity",
                ))
            }
            ConnectionRequest::HideSession { chat_id } => {
                let _ = chat_id;
                Err(reject(
                    "Archive this saved chat from Main; its retained native session is preserved",
                ))
            }
        }
    }
    fn ssh_probe(&self, id: &str, configuration: &Value) -> Reply {
        #[cfg(windows)]
        {
            windows::ssh_probe(&self.connector_root(), id, configuration)
        }
        #[cfg(not(windows))]
        {
            let _ = (id, configuration);
            Err(unavailable(
                "Native SSH inspection is not attached on this operating system",
            ))
        }
    }
    fn key_action(&self, request: KeyRequest) -> Reply {
        #[cfg(windows)]
        {
            match request {
                KeyRequest::Create { name } => {
                    windows::key_create(&self.connector_root(), &name, None)
                }
                KeyRequest::Import { name, private_key } => {
                    windows::key_create(&self.connector_root(), &name, Some(&private_key))
                }
                KeyRequest::Remove { id } => windows::key_remove(&self.connector_root(), &id),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = request;
            Err(unavailable(
                "Native key custody is not attached for this operating system",
            ))
        }
    }
}

impl OwnerApi {
    /// Trusted native startup only. Constructing the actor neither attaches it
    /// nor launches installation/qualification; the owner service does that
    /// explicitly after this complete source and root binding is verified.
    #[cfg(windows)]
    pub(in crate::service) fn prepare_connector_jobs(
        self: &Arc<Self>,
        sources: Vec<jobs::NativeConnectorSetupSource>,
    ) -> std::io::Result<Arc<jobs::NativeConnectorJobService>> {
        let (agents, connectors) = self.native_control_roots()
            .map_err(|(_, value)| std::io::Error::other(value.to_string()))?;
        let host = job_host::NativeOwnerConnectorJobHost::new(self, sources)?;
        let service = Arc::new(jobs::NativeConnectorJobService::new(
            self.host_id.clone(), &self.platform_root, connectors.clone(), agents.clone(), host,
        )?);
        service.validate_binding(&self.host_id, &self.platform_root, &connectors, &agents)?;
        Ok(service)
    }
    #[cfg(windows)]
    pub(in crate::service) fn windows_hardware_observation(&self, code: &'static str) -> Reply {
        windows::observe(code, &self.platform_root)
    }
    /// Non-secret eligibility, independent of live transport/model health.
    pub(in crate::service) fn native_agent_choices(&self) -> Reply {
        let (agent_root,_)=self.native_control_roots()?;
        let mut choices = Vec::<Value>::new();
        #[cfg(any(
            windows,
            all(target_os = "linux", feature = "native-attached-inference")
        ))]
        if let Some(roster) = self.runtime_roster() {
            let ingress = self
                .chat_ingress()
                .ok_or_else(|| unavailable("Native ingress selection unavailable"))?;
            for logical in roster.agents.values() {
                let agent=logical;
                let connection = agent
                    .connection_id
                    .as_deref()
                    .unwrap_or(&ingress.connection_id);
                choices.push(
                    json!({"id":logical.agent_id,"model":agent.model,"connection_id":connection,
                    "configured":native_profile_usable(&self.host_id,agent,connection),"verified":native_profile_state(&self.host_id,agent,connection).1}),
                );
            }
        }
        let mut profiles=Vec::new();retain_registry_profiles(&agent_root,&mut profiles)?;
        for profile in profiles {
            choices.retain(|choice|choice["id"]!=profile.agent_id);
            choices.push(json!({"id":profile.agent_id,"model":profile.model,"connection_id":profile.connection_id,"configured":profile.usable,"verified":profile.verified,"readiness_source":"retained_qualification","runtime_checked":false}));
        }
        Ok(json!(choices))
    }
    /// Shared Settings/team authority roots. A trusted startup binding wins over
    /// a service-local default, including when its agent database is absent.
    pub(in crate::service) fn native_control_roots(
        &self,
    ) -> Result<(PathBuf, PathBuf), (u16, Value)> {
        let mut agents = None;
        let mut connectors = None;
        #[cfg(any(
            windows,
            all(target_os = "linux", feature = "native-attached-inference")
        ))]
        if let Some(roster) = self.runtime_roster() {
            for agent in roster.agents.values() {
                match &agent.launch_authority {
                    Some(crate::native_launch_authority::NativeLaunchSelection::Registered {
                        registry_root,
                        ..
                    }) => retain_registry_root(&mut agents, registry_root)?,
                    Some(
                        crate::native_launch_authority::NativeLaunchSelection::OwnerDefaultBound {
                            selection,
                        },
                    ) => {
                        retain_registry_root(&mut agents, &selection.agent_registry_root)?;
                        retain_registry_root(&mut connectors, &selection.connector_registry_root)?;
                    }
                    _ => {}
                }
            }
        }
        Ok((
            agents.unwrap_or_else(|| self.control_root.join("agents")),
            connectors.unwrap_or_else(|| self.control_root.join("connectors")),
        ))
    }
    pub(in crate::service) fn authoritative_agent_root(&self) -> Result<PathBuf, (u16, Value)> {
        self.native_control_roots().map(|(agents, _)| agents)
    }
    pub(in crate::service) fn connection_control(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> (u16, Value) {
        if !matches!(method, "GET" | "POST") {
            return (405, json!({"error":"Use GET or POST"}));
        }
        if let Some(result)=self.paired_connection_control(method,route,body){return result;}
        let parsed_agent=if method=="POST"&&route=="/api/agents" {
            Some(serde_json::from_slice::<AgentRequest>(body).map_err(|_|reject("Invalid agent settings request")))
        }else{None};
        // Setup controls operate on their retained job/slot authority directly.
        // They must not enumerate every chat, peer mailbox and model variant
        // before accepting Cancel/Resume/Validate.
        #[cfg(windows)]
        if let Some(Ok(request))=&parsed_agent {
            let direct=(||->Reply {
                let service=self.connector_job_service().ok_or_else(||unavailable("Native full-platform qualification worker is not attached"))?;
                match request {
                    AgentRequest::Cancel{job_id}=>service.cancel(job_id).map_err(|e|reject(&e.to_string())),
                    AgentRequest::Resume{job_id}=>service.resume(job_id).map_err(|e|reject(&e.to_string())),
                    AgentRequest::Validate{ids}=>{
                        let _gate=self.ingress_gate.lock().map_err(|_|unavailable("Owner lifecycle is unavailable"))?;
                        let root=self.authoritative_agent_root()?;
                        start_qualification_for_registry(&service,&root,ids.clone(),crate::native_launch_authority::qualification::NativeQualificationPurpose::Validate)
                    },
                    _=>unreachable!(),
                }
            });
            if matches!(request,AgentRequest::Cancel{..}|AgentRequest::Resume{..}|AgentRequest::Validate{..}) {
                return direct().map_or_else(|error|error,|value|(200,value));
            }
        }
        let catalog_only = parsed_agent.as_ref().is_some_and(|request| matches!(request, Ok(AgentRequest::Catalog { .. })));
        let job_control=parsed_agent.as_ref().is_some_and(|request|matches!(request,Ok(AgentRequest::Cancel {..}|AgentRequest::Resume {..})));
        let disabling=parsed_agent.as_ref().is_some_and(|request|matches!(request,Ok(AgentRequest::Enable{enabled:false,..})));
        let _gate = if method=="POST"&&route=="/api/agents"&&!job_control&&!catalog_only&&!disabling {
            match self.ingress_gate.lock(){Ok(guard)=>Some(guard),Err(_)=>return unavailable("Owner lifecycle is unavailable")}
        }else{None};
        let context = (|| -> Result<Context, (u16, Value)> {
            let chats = if catalog_only { Vec::new() } else { self
                .registry
                .lock()
                .map_err(|_| unavailable("Owner registry unavailable"))?
                .chats(true)
                .map_err(|_| unavailable("Saved chats unavailable"))? };
            let mut profiles = vec![];
            let (agent_root, connector_root) = self.native_control_roots()?;
            #[cfg(any(
                windows,
                all(target_os = "linux", feature = "native-attached-inference")
            ))]
            if let Some(roster) = self.runtime_roster() {
                let ingress = self
                    .chat_ingress()
                    .ok_or_else(|| unavailable("Native ingress selection unavailable"))?;
                let candidates = roster.agents.values().cloned().collect::<Vec<_>>();
                for agent in &candidates {
                    let connection_id = agent
                        .connection_id
                        .clone()
                        .unwrap_or_else(|| ingress.connection_id.clone());
                    match &agent.launch_authority {
                        Some(crate::native_launch_authority::NativeLaunchSelection::Registered { registry_root, .. }) => {
                            let mut selected = Some(agent_root.clone()); retain_registry_root(&mut selected, registry_root)?;
                        },
                        Some(crate::native_launch_authority::NativeLaunchSelection::OwnerDefaultBound { selection }) => {
                            let mut selected = Some(agent_root.clone()); retain_registry_root(&mut selected, &selection.agent_registry_root)?;
                            let mut selected = Some(connector_root.clone()); retain_registry_root(&mut selected, &selection.connector_registry_root)?;
                        },
                        _ => {},
                    }
                    let gpu=match &agent.launch_authority {
                        Some(crate::native_launch_authority::NativeLaunchSelection::OwnerDefaultBound { selection })=>match &selection.target {
                            crate::native_owner_default_authority::NativeInferenceDevice::Local { gpu }=>gpu.clone().unwrap_or_else(||"default".into()),
                            crate::native_owner_default_authority::NativeInferenceDevice::Remote { gpu,.. }=>gpu.clone(),
                            crate::native_owner_default_authority::NativeInferenceDevice::Api { .. }=>continue,
                        },
                        Some(crate::native_launch_authority::NativeLaunchSelection::Registered { registry_root,agent_id,.. })=>{
                            let observed=crate::agents::inspect_readonly(registry_root).map_err(|_|unavailable("Selected agent registry unavailable"))?;
                            let Some(gpu)=observed.as_ref().and_then(|v|v["agents"].as_array()).and_then(|rows|rows.iter().find(|row|row["id"]==*agent_id)).and_then(|row|row["gpu"].as_str()) else {continue;};
                            gpu.to_owned()
                        },
                        _=>continue,
                    };
                    let (usable, verified) = native_profile_state(&self.host_id, agent, &connection_id);
                    let config_hash = match &agent.launch_authority {
                        Some(
                            crate::native_launch_authority::NativeLaunchSelection::Registered {
                                expected_config_hash,
                                ..
                            },
                        ) => Some(*expected_config_hash),
                        _ => None,
                    };
                    profiles.push(Profile {
                        agent_id: agent.agent_id.clone(),
                        connection_id,
                        gpu,
                        model: agent.model.clone(),
                        usable,
                        verified,
                        config_hash,
                    });
                }
            }
            retain_registry_profiles(&agent_root,&mut profiles)?;
            let mut busy = BTreeSet::new();
            let mut busy_slots=BTreeSet::new();
            let mut executions = BTreeMap::new();
            let mut roles = BTreeMap::new();
            #[cfg(any(
                windows,
                all(target_os = "linux", feature = "native-attached-inference")
            ))]
            if let Some(ingress) = self.chat_ingress() {
                for chat in &chats {
                    if chat.state != RecordState::Deleted {
                        if let Ok(Some(selection)) = ingress.coordinator.retained_chat_model_selection(chat) {
                            if selection.check(chat).is_ok() {
                                if let Ok(agent) = selection.variant.agent() {
                                    let config_hash = match agent.launch_authority { Some(crate::native_launch_authority::NativeLaunchSelection::Registered { expected_config_hash, .. }) => Some(expected_config_hash), _ => None };
                                    executions.insert(chat.id.clone(), ChatExecution { agent_id: selection.variant.source_agent_id.clone(), connection_id: agent.connection_id.clone().unwrap_or_else(|| selection.variant.startup.defaults.connection_id.clone()), model: agent.model.clone(), config_hash });
                                }
                            }
                        }
                        if let Some(route) = crate::native_communication_enrollment::retained_native_communication_route(&self.platform_root, chat).map_err(|_| unavailable("Retained peer role route could not be observed"))? {
                            let resource = crate::communication::CommunicationResources::open(&route.scope.database, &chat.agent_id, &chat.conversation_id.to_string(), &route.scope.project_scope).map_err(|_| unavailable("Retained logical peer role could not be observed"))?;
                            roles.insert(chat.id.clone(), resource.owner_role().map_err(|_| unavailable("Retained logical peer role could not be verified"))?);
                        }
                    }
                    let mut state = json!({});
                    self.apply_worker_projection(chat, &mut state);
                    if state["active"] == true || state["native_launch_preparing"] == true {
                        busy.insert(chat.id.clone());
                    }
                    if let Some(snapshot)=ingress.coordinator.snapshot(chat).map_err(|error|unavailable(&format!("Active execution state unavailable: {error}")))?{
                        if snapshot.preparing||snapshot.thread.as_ref().is_some_and(|thread|matches!(thread.thread_state,crate::native_chat_dispatch::ThreadState::Starting|crate::native_chat_dispatch::ThreadState::Running)){
                            busy.insert(chat.id.clone());
                            if let Some(slot)=ingress.coordinator.execution_slot(chat).map_err(|error|unavailable(&format!("Active execution slot unavailable: {error}")))?{busy_slots.insert(slot);}
                            if let Some(lease)=snapshot.worker.as_ref().and_then(|worker|worker.agent_lease.as_ref()){busy_slots.insert(lease.agent_id.clone());}
                        }
                    }
                }
                let _ = ingress;
            }
            if !busy.is_empty(){
                let leases=crate::agents::inspect_readonly(&agent_root).map_err(|error|unavailable(&format!("Active slot leases unavailable: {error}")))?;
                for row in leases.as_ref().and_then(|value|value["agents"].as_array()).into_iter().flatten(){
                    if row["chat_id"].as_str().is_some_and(|chat|busy.contains(chat)){if let Some(id)=row["id"].as_str(){busy_slots.insert(id.to_owned());}}
                }
            }
            Ok(Context {
                coordinator:self.chat_ingress().map(|ingress|ingress.coordinator.clone()),
                control_root: self.control_root.clone(),
                agent_registry_root: Some(agent_root),
                connector_registry_root: Some(connector_root),
                profiles,
                chats,
                busy,
                busy_slots,
                executions,
                roles,
                activation: self.agent_activation_service(),
                #[cfg(windows)]
                jobs:self.connector_job_service(),
            })
        })();
        let result = context.and_then(|context| match (method, route) {
            ("GET", "/api/connections") => context.connection_snapshot(),
            ("GET", "/api/agents") => context.slot_snapshot(),
            ("POST", "/api/agents") => parsed_agent.unwrap_or_else(||Err(reject("Invalid agent settings request")))
                .and_then(|request|context.agent_action(request)),
            ("POST", "/api/connections") => serde_json::from_slice(body)
                .map_err(|_| reject("Invalid connection settings request"))
                .and_then(|request| context.connection_action(request)),
            ("POST", "/api/connection-keys") => serde_json::from_slice(body)
                .map_err(|_| reject("Invalid saved key request"))
                .and_then(|request| context.key_action(request)),
            _ => Err((
                405,
                json!({"error":"Unsupported connection settings request"}),
            )),
        });
        result.map_or_else(|error| error, |mut value| {
            #[cfg(windows)]
            if method=="GET"&&matches!(route,"/api/connections"|"/api/agents"){value["setup_errors"]=self.connector_source_problems();}
            (200,value)
        })
    }
}

#[cfg(test)]
#[path = "native_connections_ui.rs"]
mod tests;
