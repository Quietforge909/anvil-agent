//! Native owner-controlled model-service lifecycle. Trusted startup supplies
//! pinned launch adapters; browser input selects only an existing exact slot.
//! A completed launch receipt is not a model qualification or a fake task turn.
#[path="agent_activation_host.rs"]
mod native_host;
#[path="agent_activation_waiters.rs"]
mod owner_waiters;
#[path="agent_activation_removals.rs"]
mod owner_removals;
pub(in crate::service) use owner_waiters::{NativeOwnerStartIntent, NativeOwnerStartWaiter};
pub(in crate::service) use native_host::NativeOwnerActivationHost;
use crate::{
    agents, native_runtime_profile::NativeSupportingEvidence,
    owner_ui_registry::ModelProfileReference,
};
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use local_ai_isolation::{BoundedChild, BoundedCommandSpec};
use local_ai_model::{ConnectorSseClientConfig, UnixSseClient, UnixSseLimits};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

fn fail(message: impl std::fmt::Display) -> io::Error {
    io::Error::other(message.to_string())
}
const MAX_JSON: u64 = 4 * 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAgentServiceMember {
    pub agent_id: String,
    pub connection_id: String,
    pub gpu: String,
    pub config_hash: Sha256Digest,
    pub model: ModelProfileReference,
    pub runtime_manifest_sha256: Sha256Digest,
    pub inference_recipe_sha256: Sha256Digest,
    pub behavior_profile_sha256: Sha256Digest,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeServiceAdapter {
    pub executable: NativeSupportingEvidence,
    pub arguments: Vec<String>,
    pub supporting_files: Vec<NativeSupportingEvidence>,
    pub environment: BTreeMap<String, String>,
    pub working_directory: PathBuf,
    /// Adapter operations return promptly; model loading is observed over ticks.
    pub operation_timeout_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeServiceReadiness {
    pub address: SocketAddr,
    pub model_alias: String,
    pub bearer_token_file: Option<NativeSupportingEvidence>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAgentServiceDescriptor {
    pub version: u16,
    pub service_id: String,
    pub execution_host_id: String,
    pub members: Vec<NativeAgentServiceMember>,
    pub engine_identity_sha256: Sha256Digest,
    pub adapter: NativeServiceAdapter,
    pub readiness: NativeServiceReadiness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_process: Option<NativeServiceProcessReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_process_source: Option<NativeSupportingEvidence>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeServiceProcessReceipt {
    pub version: u16,
    pub operation_id: String,
    pub service_id: String,
    pub descriptor_sha256: Sha256Digest,
    pub engine_identity_sha256: Sha256Digest,
    pub process_id: u32,
    /// Exact process creation/boot identity, not only a reusable numeric PID.
    pub start_identity: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeServiceObservation {
    Starting {
        receipt: NativeServiceProcessReceipt,
    },
    Absent {
        operation_id: String,
        definitive: bool,
    },
    Running {
        receipt: NativeServiceProcessReceipt,
    },
    Exited {
        receipt: NativeServiceProcessReceipt,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeServiceBindingRequest {
    pub descriptor_sha256: Sha256Digest,
    pub service: NativeAgentServiceDescriptor,
    pub process: NativeServiceProcessReceipt,
    pub readiness_sha256: Sha256Digest,
    pub readiness: NativeServiceReadinessReceipt,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeServiceReadinessReceipt {
    pub version: u16,
    pub descriptor_sha256: Sha256Digest,
    pub process_sha256: Sha256Digest,
    pub address: SocketAddr,
    pub model_alias: String,
    pub health: Value,
    pub models: Value,
    pub observed_ms: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeServiceBindingReceipt {
    pub version: u16,
    pub descriptor_sha256: Sha256Digest,
    pub process_sha256: Sha256Digest,
    pub readiness_sha256: Sha256Digest,
    pub runtime_bindings: BTreeMap<String, Sha256Digest>,
}
/// Trusted desktop attachment, independent of the bounded lifecycle subprocess.
/// Implementations must retain/check real factory authority, never acknowledge
/// an unknown endpoint or a different model as though it were connected.
pub trait NativeAgentActivationHost: Send + Sync {
    fn prepare_transport(&self,_descriptor:&NativeAgentServiceDescriptor)->io::Result<()> {Ok(())}
    fn stop_work_for_removal(&self,_ids:&[String],_connections:&[String])->io::Result<bool>{Err(fail("Owner removal worker-stop bridge unavailable"))}
    fn cancel_jobs_for_removal(&self,_connections:&[String])->io::Result<bool>{Ok(true)}
    fn remove_metadata(&self,_record:&crate::native_owner_retirement::Record)->io::Result<()>{Err(fail("Owner removal metadata bridge unavailable"))}
    fn verify(&self, descriptor: &NativeAgentServiceDescriptor) -> io::Result<()>;
    fn idle(&self, descriptor: &NativeAgentServiceDescriptor) -> io::Result<bool>;
    fn agent_idle(
        &self,
        descriptor: &NativeAgentServiceDescriptor,
        _agent: &str,
    ) -> io::Result<bool> {
        self.idle(descriptor)
    }
    fn bind(
        &self,
        request: &NativeServiceBindingRequest,
    ) -> io::Result<NativeServiceBindingReceipt>;
    fn observe_binding(
        &self,
        request: &NativeServiceBindingRequest,
    ) -> io::Result<Option<NativeServiceBindingReceipt>>;
    fn unbind(
        &self,
        request: &NativeServiceBindingRequest,
        receipt: &NativeServiceBindingReceipt,
    ) -> io::Result<()>;
}
#[derive(Clone)]
struct Selected {
    descriptor: NativeAgentServiceDescriptor,
    pin: NativeSupportingEvidence,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Queued,
    WaitingIdle,
    Observe,
    RetiringGeneration,
    Readiness,
    Binding,
    Enable,
    Cancelling,
    Complete,
    Cancelled,
    Failed,
    NeedsAttention,
}
impl Phase {
    fn terminal(&self) -> bool {
        matches!(
            self,
            Self::Complete | Self::Cancelled | Self::Failed | Self::NeedsAttention
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    version: u16,
    id: String,
    agent_id: String,
    service_id: String,
    descriptor_sha256: Sha256Digest,
    config_hash: Sha256Digest,
    proof_sha256: Sha256Digest,
    operation_id: String,
    phase: Phase,
    cancel_requested: bool,
    owns_engine: bool,
    start_requested: bool,
    process: Option<NativeServiceProcessReceipt>,
    binding: Option<NativeServiceBindingReceipt>,
    binding_requested: bool,
    owns_binding: bool,
    readiness_sha256: Option<Sha256Digest>,
    message: String,
    revision: u64,
    readiness: Option<NativeServiceReadinessReceipt>,
    dependency: Option<String>,
    failure: bool,
    cleanup_confirmed: bool,
    retained_for_shared: bool,
    failure_phase: Option<Phase>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_owner_starts: Vec<NativeOwnerStartWaiter>,
}
pub struct NativeAgentActivationService {
    root: PathBuf,
    registry: PathBuf,
    host_id: String,
    services: Mutex<BTreeMap<String, Selected>>,
    retiring_services:Mutex<BTreeSet<String>>,
    pending_qualification_jobs:Mutex<BTreeMap<String,BTreeSet<String>>>,
    disabling_agents:Mutex<BTreeSet<String>>,
    host: Arc<dyn NativeAgentActivationHost>,
    gate: Mutex<()>,
    tick_gate: Mutex<()>,
}
pub(in crate::service) struct NativeDisableGuard<'a>{service:&'a NativeAgentActivationService,id:String}
impl Drop for NativeDisableGuard<'_>{fn drop(&mut self){if let Ok(mut ids)=self.service.disabling_agents.lock(){ids.remove(&self.id);}}}
fn directory(path: &Path) -> io::Result<PathBuf> {
    if !path.exists() {
        private_fs::create_directory(path)?;
    }
    let root = Root::open(path)?;
    if !local_ai_host::is_canonical_path(path)? || !private_fs::is_owner_private(path)? {
        return Err(fail(
            "Activation custody must be owner-private and canonical",
        ));
    }
    Ok(root.path().to_owned())
}
fn read(path: &Path, limit: u64, private: bool) -> io::Result<Vec<u8>> {
    let root = Root::open(
        path.parent()
            .ok_or_else(|| fail("Missing retained parent"))?,
    )?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| fail("Invalid retained filename"))?;
    let (mut file, state) = root.open_read(name).map_err(fail)?;
    if (private && state.links != 1)
        || state.size < 0
        || state.size as u64 > limit
        || (private && !private_fs::is_owner_private(path)?)
    {
        return Err(fail("Retained activation object is unsafe or oversized"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit || file_state(&file)? != state {
        return Err(fail(
            "Retained activation object changed during observation",
        ));
    }
    Ok(bytes)
}
fn pinned(pin: &NativeSupportingEvidence, private: bool, limit: u64) -> io::Result<Vec<u8>> {
    let bytes = read(&pin.path, limit, private)?;
    if Sha256Digest::hash(&bytes) != pin.sha256 {
        return Err(fail("Trusted activation identity changed"));
    }
    Ok(bytes)
}
fn publish(root: &Path, name: &str, value: &impl Serialize, new: bool) -> io::Result<()> {
    let root = Root::open(root)?;
    let stage = format!(".activation-{}.pending", uuid::Uuid::new_v4());
    let mut file = root.create_private_child(&stage, false).map_err(fail)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.sync_all()?;
    drop(file);
    if new {
        root.rename_child_no_replace(&stage, name).map_err(fail)?;
    } else {
        root.replace_child(&stage, name).map_err(fail)?;
    }
    private_fs::sync_directory(root.path())
}
fn digest(value: &impl Serialize) -> io::Result<Sha256Digest> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn uuid(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|u| u.get_version_num() == 4 && u.to_string() == id)
}
impl NativeAgentServiceDescriptor {
    fn validate(&self, host: &str, id: &str) -> io::Result<()> {
        if self.version != 1
            || self.execution_host_id != host
            || self.service_id != id
            || !valid_id(id)
            || self.members.is_empty()
            || self.members.len() > 64
            || self
                .engine_identity_sha256
                .as_bytes()
                .iter()
                .all(|b| *b == 0)
            || !self.readiness.address.ip().is_loopback()
            || self.readiness.address.port() == 0
            || self.readiness.model_alias.is_empty()
            || self.readiness.model_alias.len() > 512
            || self.readiness.model_alias.chars().any(char::is_control)
        {
            return Err(fail("Invalid trusted service identity or topology"));
        }
        let mut ids = BTreeSet::new();
        for member in &self.members {
            if crate::owner_ui_registry::validate_agent_id(&member.agent_id).is_err()
                || !ids.insert(&member.agent_id)
                || member.connection_id.is_empty()
                || member.gpu.is_empty()
                || member.model.manifest_sha256.is_none()
            {
                return Err(fail("Invalid trusted service member"));
            }
        }
        if self.adapter.operation_timeout_ms == 0
            || self.adapter.operation_timeout_ms > 120_000
            || self.adapter.arguments.len() > 64
            || self.adapter.supporting_files.len() > 64
            || self.adapter.environment.len() > 64
            || self
                .adapter
                .arguments
                .iter()
                .any(|a| a.len() > 8192 || a.contains('\0'))
            || self.adapter.environment.iter().any(|(k, v)| {
                k.is_empty()
                    || k.contains(['\0', '='])
                    || v.contains('\0')
                    || k.len() + v.len() > 32768
            })
        {
            return Err(fail("Invalid bounded lifecycle adapter"));
        }
        if self.adapter.executable.path.canonicalize()? != self.adapter.executable.path
            || self.adapter.working_directory.canonicalize()? != self.adapter.working_directory
        {
            return Err(fail("Lifecycle adapter must use exact canonical paths"));
        }
        Root::open(&self.adapter.working_directory)?;
        match (&self.retained_process, &self.retained_process_source) {
            (None, None) => {}
            (Some(process), Some(source))
                if process.version == 1
                    && uuid(&process.operation_id)
                    && process.service_id == self.service_id
                    && process.engine_identity_sha256 == self.engine_identity_sha256
                    && process.descriptor_sha256 == source.sha256
                    && process.process_id > 0
                    && !process.start_identity.is_empty() =>
            {
                pinned(source, true, MAX_JSON)?;
            }
            _ => {
                return Err(fail(
                    "Retained service adoption requires its exact original process receipt and pinned provenance",
                ));
            }
        }
        pinned(&self.adapter.executable, false, 256 * 1024 * 1024)?;
        for pin in &self.adapter.supporting_files {
            pinned(pin, true, 256 * 1024 * 1024)?;
        }
        if let Some(pin) = &self.readiness.bearer_token_file {
            pinned(pin, true, 16 * 1024)?;
        }
        Ok(())
    }
}
impl NativeAgentActivationService {
    pub fn open(
        root: &Path,
        agent_registry_root: PathBuf,
        execution_host_id: String,
        service_pins: BTreeMap<String, NativeSupportingEvidence>,
        host: Arc<dyn NativeAgentActivationHost>,
    ) -> io::Result<Arc<Self>> {
        if execution_host_id.is_empty() || service_pins.len() > 256 {
            return Err(fail("Invalid activation authority selection"));
        }
        let mut services = BTreeMap::new();
        let mut members = BTreeSet::new();
        for (id, pin) in service_pins {
            if crate::native_owner_retirement::descriptor_removed(root.parent().ok_or_else(||fail("Activation platform root absent"))?,&execution_host_id,&pin)? {continue;}
            let descriptor: NativeAgentServiceDescriptor =
                serde_json::from_slice(&pinned(&pin, true, MAX_JSON)?)?;
            descriptor.validate(&execution_host_id, &id)?;
            for member in &descriptor.members {
                if !members.insert(member.agent_id.clone()) {
                    return Err(fail("One agent cannot select two service authorities"));
                }
            }
            host.verify(&descriptor)?;
            services.insert(id, Selected { descriptor, pin });
        }
        Ok(Arc::new(Self {
            root: directory(root)?,
            registry: agent_registry_root,
            host_id: execution_host_id.clone(),
            services:Mutex::new(services),
            host,
            gate: Mutex::new(()),
            tick_gate: Mutex::new(()),
            retiring_services:Mutex::new(crate::native_owner_retirement::pending_groups(root.parent().ok_or_else(||fail("Activation platform root absent"))?,&execution_host_id)?),
            pending_qualification_jobs:Mutex::new(BTreeMap::new()),
            disabling_agents:Mutex::new(BTreeSet::new()),
        }))
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn registry_root(&self) -> &Path {
        &self.registry
    }
    pub fn execution_host_id(&self) -> &str {
        &self.host_id
    }
    pub(in crate::service) fn verify_startup_member(&self, agent:&crate::native_chat_startup::NativeChatStartupAgent, connection:&str, config:Sha256Digest) -> io::Result<()> {
        let selected = self.selected(&agent.agent_id)?;
        self.check_retirement_fence(&selected.descriptor.service_id)?;
        let member = selected.descriptor.members.iter().find(|m| m.agent_id == agent.agent_id).ok_or_else(||fail("Selected service member absent"))?;
        if member.config_hash != config || member.model != agent.model || member.connection_id != connection
            || member.runtime_manifest_sha256 != agent.runtime_manifest.sha256 || member.inference_recipe_sha256 != agent.inference_recipe.sha256
            || member.behavior_profile_sha256 != agent.behavior_profile.manifest_sha256 {
            return Err(fail("Saved model variant differs from its exact registered service descriptor"));
        }
        Ok(())
    }
    fn selected(&self, agent: &str) -> io::Result<Selected> {
        self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?
            .values()
            .find(|s| s.descriptor.members.iter().any(|m| m.agent_id == agent))
            .cloned()
            .ok_or_else(|| fail("This agent has no trusted native service launch descriptor"))
    }
    /// Add only a committed, independently verified qualification descriptor to
    /// this same actor. No process is started and existing authorities cannot
    /// be overwritten or shadowed by a second catalog/actor.
    pub(in crate::service) fn admit_descriptor(&self,pin:&NativeSupportingEvidence)->io::Result<()> {
        if crate::native_owner_retirement::descriptor_removed(self.root.parent().ok_or_else(||fail("Activation platform root absent"))?,&self.host_id,pin)? {return Ok(());}
        self.stage_descriptor(pin,&[])
    }
    pub(in crate::service) fn publish_owner_descriptor(&self,pin:&NativeSupportingEvidence)->io::Result<()> {
        let descriptor:NativeAgentServiceDescriptor=serde_json::from_slice(&pinned(pin,true,MAX_JSON)?)?;
        let prior=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.values().filter(|old|old.descriptor.members.iter().any(|m|descriptor.members.iter().any(|n|m.agent_id==n.agent_id))).map(|old|old.pin.clone()).collect::<Vec<_>>();
        self.stage_descriptor(pin,&prior)
    }
    /// Explicit, retained requalification may replace only the listed previous
    /// groups. All work/claims must be settled and exact old effects retired.
    pub(in crate::service) fn stage_descriptor(&self,pin:&NativeSupportingEvidence,prior:&[NativeSupportingEvidence])->io::Result<()> {
        let _tick=self.tick_gate.lock().map_err(|_|fail("Lifecycle transition unavailable"))?;
        let descriptor:NativeAgentServiceDescriptor=serde_json::from_slice(&pinned(pin,true,MAX_JSON)?)?;
        descriptor.validate(&self.host_id,&descriptor.service_id)?;
        for member in &descriptor.members {if self.pending_removal(&member.agent_id)? {return Err(fail("Owner removal is pending for this exact cohort; no new descriptor may publish behind it"));}}
        self.host.verify(&descriptor)?;
        let services=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?;
        if let Some(old)=services.get(&descriptor.service_id) {
            if old.pin.sha256==pin.sha256&&old.pin.path==pin.path{return Ok(());}
            return Err(fail("A different admitted descriptor owns this service identity"));
        }
        let conflicts=services.values().filter(|old|prior.iter().any(|p|p.path==old.pin.path&&p.sha256==old.pin.sha256)||descriptor.members.iter().any(|m|old.descriptor.members.iter().any(|n|m.agent_id==n.agent_id))).cloned().collect::<Vec<_>>();
        if services.len()>=256&&conflicts.is_empty() {return Err(fail("Admitted service catalog exceeds its bound"));}
        if conflicts.iter().any(|old|!prior.iter().any(|p|p.path==old.pin.path&&p.sha256==old.pin.sha256)) {return Err(fail("Admitted service member is already owned by an unselected qualification"));}
        drop(services);
        self.retire_groups(&conflicts,true)?;
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        let mut services=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?;
        for old in &conflicts {services.remove(&old.descriptor.service_id);}
        services.insert(descriptor.service_id.clone(),Selected{descriptor,pin:pin.clone()});
        let mut retiring=self.retiring_services.lock().map_err(|_|fail("Lifecycle retirement fence unavailable"))?;
        for old in conflicts {retiring.remove(&old.descriptor.service_id);}
        Ok(())
    }
    pub(in crate::service) fn retire_for_qualification(&self,ids:&[String],address:SocketAddr)->io::Result<()> {
        let _tick=self.tick_gate.lock().map_err(|_|fail("Lifecycle transition unavailable"))?;
        let prior=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.values()
            .filter(|s|s.descriptor.readiness.address==address||s.descriptor.members.iter().any(|m|ids.contains(&m.agent_id))).cloned().collect::<Vec<_>>();
        self.retire_groups(&prior,true)
    }
    pub(in crate::service) fn qualification_cleanup_pending(&self,ids:&[String],address:SocketAddr)->io::Result<bool> {
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        let groups=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.values().filter(|s|s.descriptor.readiness.address==address||s.descriptor.members.iter().any(|m|ids.contains(&m.agent_id))).map(|s|s.descriptor.service_id.clone()).collect::<BTreeSet<_>>();
        Ok(self.jobs()?.iter().any(|job|groups.contains(&job.service_id)&&job.cancel_requested&&matches!(job.phase,Phase::Cancelling)))
    }
    pub(in crate::service) fn restore_qualification_fence(&self,ids:&[String],address:SocketAddr)->io::Result<()> {
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        let groups=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.values().filter(|s|s.descriptor.readiness.address==address||s.descriptor.members.iter().any(|m|ids.contains(&m.agent_id))).map(|s|s.descriptor.service_id.clone()).collect::<BTreeSet<_>>();
        if self.jobs()?.iter().filter(|j|groups.contains(&j.service_id)).any(|j|!j.cleanup_confirmed||!j.phase.terminal()||j.pending_owner_starts.iter().any(|w|!matches!(w.state,owner_waiters::NativeOwnerStartState::Complete|owner_waiters::NativeOwnerStartState::Cancelled))) {return Err(fail("Fresh qualification cannot infer retirement of a changed or claimed lifecycle generation"));}
        self.retiring_services.lock().map_err(|_|fail("Lifecycle retirement fence unavailable"))?.extend(groups);Ok(())
    }
    /// Retained explicit setup intent only blocks new starts. Existing work and
    /// claims are untouched; the normal async job reconciles their retirement.
    pub(in crate::service) fn fence_pending_qualification(&self,ids:&[String],address:SocketAddr)->io::Result<()> {
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        let groups=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.values().filter(|s|s.descriptor.readiness.address==address||s.descriptor.members.iter().any(|m|ids.contains(&m.agent_id))).map(|s|s.descriptor.service_id.clone()).collect::<BTreeSet<_>>();
        self.retiring_services.lock().map_err(|_|fail("Lifecycle retirement fence unavailable"))?.extend(groups);Ok(())
    }
    /// Pending owner jobs own independent fences, including before a plan exists.
    /// Cancelling one job cannot release a successor's claim on the same service.
    pub(in crate::service) fn fence_pending_qualification_job(&self,job_id:&str,ids:&[String],address:SocketAddr)->io::Result<()> {
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        let groups=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.values().filter(|s|s.descriptor.readiness.address==address||s.descriptor.members.iter().any(|m|ids.contains(&m.agent_id))).map(|s|s.descriptor.service_id.clone()).collect::<BTreeSet<_>>();
        self.pending_qualification_jobs.lock().map_err(|_|fail("Pending qualification fences unavailable"))?.insert(job_id.into(),groups);Ok(())
    }
    pub(in crate::service) fn release_pending_qualification_job(&self,job_id:&str)->io::Result<()> {
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        self.pending_qualification_jobs.lock().map_err(|_|fail("Pending qualification fences unavailable"))?.remove(job_id);Ok(())
    }
    fn pending_qualification_blocks(&self,service:&str)->io::Result<bool> {
        Ok(self.pending_qualification_jobs.lock().map_err(|_|fail("Pending qualification fences unavailable"))?.values().any(|groups|groups.contains(service)))
    }
    pub(in crate::service) fn release_qualification_fence(&self,ids:&[String],address:SocketAddr)->io::Result<()> {
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        let groups=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.values().filter(|s|s.descriptor.readiness.address==address||s.descriptor.members.iter().any(|m|ids.contains(&m.agent_id))).map(|s|s.descriptor.service_id.clone()).collect::<BTreeSet<_>>();
        self.retiring_services.lock().map_err(|_|fail("Lifecycle retirement fence unavailable"))?.retain(|s|!groups.contains(s));Ok(())
    }
    fn retire_groups(&self,conflicts:&[Selected],keep_fenced:bool)->io::Result<()> {
        let ids=conflicts.iter().map(|s|s.descriptor.service_id.clone()).collect::<BTreeSet<_>>();
        {
            let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
            if self.jobs()?.iter().filter(|j|ids.contains(&j.service_id)).any(|j|!j.phase.terminal()||j.pending_owner_starts.iter().any(|w|!matches!(w.state,owner_waiters::NativeOwnerStartState::Complete|owner_waiters::NativeOwnerStartState::Cancelled))) {return Err(fail("Previous qualification has unsettled activation or owner claims"));}
            self.retiring_services.lock().map_err(|_|fail("Lifecycle retirement fence unavailable"))?.extend(ids.iter().cloned());
        }
        let result=(|| {
        for old in conflicts {
            if !self.host.idle(&old.descriptor)? {return Err(fail("Previous qualified group is still working"));}
            for mut job in self.jobs()?.into_iter().filter(|j|j.service_id==old.descriptor.service_id) {
                if !job.phase.terminal()||job.pending_owner_starts.iter().any(|w|!matches!(w.state,owner_waiters::NativeOwnerStartState::Complete|owner_waiters::NativeOwnerStartState::Cancelled)) {
                    return Err(fail("Previous qualification has unsettled activation or owner claims"));
                }
                if job.start_requested {
                    match adapter(old,&job,"observe")? {
                        NativeServiceObservation::Running{receipt}|NativeServiceObservation::Starting{receipt} if job.owns_engine => {
                            verify_process(old,&job,&receipt)?;
                            if job.process.as_ref()!=Some(&receipt)||!matches!(adapter(old,&job,"stop")?,NativeServiceObservation::Absent{operation_id,definitive:true}if operation_id==job.operation_id) {return Err(fail("Previous exact owned generation retirement is unconfirmed"));}
                        }
                        NativeServiceObservation::Absent{operation_id,definitive:true}if operation_id==job.operation_id=>{},
                        NativeServiceObservation::Exited{receipt}=>verify_process(old,&job,&receipt)?,
                        _=>return Err(fail("Previous generation ownership is ambiguous; no replacement installed")),
                    }
                }
                if job.binding_requested&&job.owns_binding {
                    let request=binding_request(old,&job)?;
                    if let Some(binding)=self.host.observe_binding(&request)?.or(job.binding.clone()) {verify_binding(&request,&binding)?;self.host.unbind(&request,&binding)?;}
                }
                let revision=job.revision;job.phase=Phase::Cancelled;job.cleanup_confirmed=true;job.message="Superseded by an explicit settled qualification; old evidence retained".into();
                if !self.update(&job.id.clone(),revision,job)? {return Err(fail("Previous lifecycle changed during supersession"));}
            }
        }
        Ok(())})();
        if !keep_fenced||result.is_err() {self.retiring_services.lock().map_err(|_|fail("Lifecycle retirement fence unavailable"))?.retain(|id|!ids.contains(id));}
        result
    }
    fn check_selected_current(&self,selected:&Selected)->io::Result<()> {
        self.check_retirement_fence(&selected.descriptor.service_id)?;
        if !self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.get(&selected.descriptor.service_id).is_some_and(|s|s.pin.path==selected.pin.path&&s.pin.sha256==selected.pin.sha256) {return Err(fail("The selected lifecycle descriptor was superseded before this request"));}
        Ok(())
    }
    fn check_retirement_fence(&self,service:&str)->io::Result<()> {
        if self.pending_qualification_blocks(service)? || self.retiring_services.lock().map_err(|_|fail("Lifecycle retirement fence unavailable"))?.contains(service) || crate::native_owner_retirement::pending_groups(self.root.parent().ok_or_else(||fail("Activation platform root absent"))?,&self.host_id)?.contains(service) {return Err(fail("This exact service is retiring for an explicit qualification/removal; retry after it settles"));}
        Ok(())
    }
    fn jobs(&self) -> io::Result<Vec<Job>> {
        let mut jobs = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            if !uuid(id) {
                continue;
            }
            let job: Job = serde_json::from_slice(&read(&entry.path(), MAX_JSON, true)?)?;
            if job.version != 1 || job.id != id || !uuid(&job.operation_id) {
                return Err(fail("Activation journal identity changed"));
            }
            jobs.push(job);
        }
        Ok(jobs)
    }
    fn load(&self, id: &str) -> io::Result<Job> {
        if !uuid(id) {
            return Err(fail("Invalid activation job"));
        }
        let job: Job = serde_json::from_slice(&read(
            &self.root.join(format!("{id}.json")),
            MAX_JSON,
            true,
        )?)?;
        if job.id != id || job.version != 1 {
            return Err(fail("Activation journal mismatch"));
        }
        Ok(job)
    }
    fn save(&self, job: &Job, new: bool) -> io::Result<()> {
        publish(&self.root, &format!("{}.json", job.id), job, new)
    }
    fn proof(&self, selected: &Selected, agent: &str) -> io::Result<(Sha256Digest, Sha256Digest)> {
        let snapshot = agents::inspect_readonly(&self.registry)
            .map_err(|_| fail("Current native agent registry unavailable"))?
            .ok_or_else(|| fail("Native slots have not been configured"))?;
        let rows = snapshot["agents"]
            .as_array()
            .ok_or_else(|| fail("Invalid native slot registry"))?;
        for member in &selected.descriptor.members {
            let row = rows
                .iter()
                .find(|r| r["id"] == member.agent_id)
                .ok_or_else(|| fail("Trusted service member is no longer configured"))?;
            if row["config_hash"] != member.config_hash.to_string()
                || row["connection_id"] != member.connection_id
                || row["gpu"] != member.gpu
                || row["profile"] != member.model.profile_id
                || row["context_tokens"] != member.model.context_tokens
            {
                return Err(fail(
                    "Service member configuration or measured proof changed",
                ));
            }
        }
        let member = selected
            .descriptor
            .members
            .iter()
            .find(|m| m.agent_id == agent)
            .ok_or_else(|| fail("Selected member not found"))?;
        Ok((member.config_hash, digest(&selected.descriptor)?))
    }
    /// Metadata-only check used by owner Enable to prepare a newly saved allocation.
    pub(in crate::service) fn needs_owner_setup(&self,agent:&str,hash:Sha256Digest)->io::Result<bool> {
        let services=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?;
        let Some(selected)=services.values().find(|s|s.descriptor.members.iter().any(|m|m.agent_id==agent)) else {return Ok(true)};
        let snapshot=agents::inspect_readonly(&self.registry).map_err(fail)?.unwrap_or_else(||json!({"agents":[]}));
        Ok(selected.descriptor.members.iter().any(|m|m.agent_id==agent&&m.config_hash!=hash || !snapshot["agents"].as_array().is_some_and(|rows|rows.iter().any(|r|r["id"]==m.agent_id&&r["config_hash"]==json!(m.config_hash)))))
    }
    pub fn enqueue(&self, agent_id: &str, expected_config_hash: Sha256Digest) -> io::Result<Value> {
        if self.disable_pending(agent_id)?{return Err(fail("This agent is settling an owner Disable; enable it after Stop settles"));}
        let selected = self.selected(agent_id)?;
        selected
            .descriptor
            .validate(&self.host_id, &selected.descriptor.service_id)?;
        pinned(&selected.pin, true, MAX_JSON)?;
        self.host.verify(&selected.descriptor)?;
        let (config_hash, proof_sha256) = self.proof(&selected, agent_id)?;
        if config_hash != expected_config_hash {
            return Err(fail("Refresh the selected agent before activation"));
        }
        let _gate = self
            .gate
            .lock()
            .map_err(|_| fail("Activation journal unavailable"))?;
        let jobs = self.jobs()?;
        self.check_selected_current(&selected)?;
        if jobs.iter().any(|j| {
            matches!(j.phase, Phase::NeedsAttention)
                && j.service_id == selected.descriptor.service_id
        }) {
            return Err(fail(
                "Reconcile or cancel this service's retained activation before starting another operation",
            ));
        }
        if let Some(job) = jobs
            .iter()
            .find(|j| !j.phase.terminal() && j.agent_id == agent_id)
        {
            return Ok(json!({"queued":true,"job":public_job(job),"already_queued":true}));
        }
        let predecessor = jobs
            .iter()
            .find(|j| !j.phase.terminal() && j.service_id == selected.descriptor.service_id);
        let terminated: BTreeSet<_> = jobs
            .iter()
            .filter(|j| j.cleanup_confirmed && j.owns_engine && j.start_requested)
            .map(|j| j.operation_id.as_str())
            .collect();
        let retained = jobs.iter().find(|j| {
            (matches!(j.phase, Phase::Complete) || j.retained_for_shared)
                && j.descriptor_sha256 == selected.pin.sha256
                && j.process.is_some()
                && !terminated.contains(j.operation_id.as_str())
        });
        let job = Job {
            version: 1,
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: agent_id.into(),
            service_id: selected.descriptor.service_id.clone(),
            descriptor_sha256: selected.pin.sha256,
            config_hash,
            proof_sha256,
            operation_id: predecessor
                .or(retained)
                .map(|j| j.operation_id.clone())
                .or_else(|| {
                    selected
                        .descriptor
                        .retained_process
                        .as_ref()
                        .map(|p| p.operation_id.clone())
                })
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            phase: Phase::Queued,
            cancel_requested: false,
            owns_engine: predecessor.is_none()
                && retained.is_none()
                && selected.descriptor.retained_process.is_none(),
            start_requested: false,
            process: retained
                .and_then(|j| j.process.clone())
                .or_else(|| selected.descriptor.retained_process.clone()),
            binding: None,
            binding_requested: false,
            owns_binding: false,
            readiness_sha256: None,
            readiness: None,
            dependency: predecessor.map(|j| j.id.clone()),
            failure: false,
            cleanup_confirmed: false,
            retained_for_shared: false,
            failure_phase: None,
            pending_owner_starts: Vec::new(),
            message: "Queued native service activation; inference has not been started".into(),
            revision: 1,
        };
        self.save(&job, true)?;
        Ok(json!({"queued":true,"job":public_job(&job)}))
    }
    /// Owner Send/Resume preflight. Never starts inference or invents authority.
    /// Call before acquiring the owner ingress gate or preparing a worker.
    pub fn ensure_activation(&self, agent_id: &str, expected_config_hash: Sha256Digest) -> io::Result<Value> {
        let selected = self.selected(agent_id)?;
        self.check_retirement_fence(&selected.descriptor.service_id)?;
        self.host.verify(&selected.descriptor)?;
        let (config, _) = self.proof(&selected, agent_id)?;
        if config != expected_config_hash { return Err(fail("Refresh the selected agent before activation")); }
        pinned(&selected.pin, true, MAX_JSON)?;
        let completed = {
            let _gate = self.gate.lock().map_err(|_| fail("Activation journal unavailable"))?;
            self.check_selected_current(&selected)?;
            self.jobs()?.into_iter().rev().find(|j| j.agent_id == agent_id && j.descriptor_sha256 == selected.pin.sha256 && matches!(j.phase, Phase::Complete) && !j.cleanup_confirmed)
        };
        if let Some(job) = completed {
            // A stale or unreachable adapter must not be treated as proof of exit.
            if let NativeServiceObservation::Running { receipt } = adapter(&selected, &job, "observe")? {
                verify_process(&selected, &job, &receipt)?;
                if job.process.as_ref() != Some(&receipt) { return Err(fail("Service process generation changed")); }
                let request = binding_request(&selected, &job)?;
                if let Some(binding) = self.host.observe_binding(&request)? {
                    verify_binding(&request, &binding)?;
                    if readiness(&selected, &job)?.is_some() {
                        return Ok(json!({"ready":true,"job":public_job(&job)}));
                    }
                }
            }
        }
        let mut result = self.enqueue(agent_id, expected_config_hash)?;
        result["ready"] = json!(false);
        Ok(result)
    }
    pub fn snapshot(&self) -> io::Result<Value> {
        let _g = self
            .gate
            .lock()
            .map_err(|_| fail("Activation journal unavailable"))?;
        let mut jobs=self.jobs()?.iter().map(public_job).collect::<Vec<_>>();jobs.extend(self.removal_snapshot()?);
        Ok(json!({"jobs":jobs,"setup_available":!self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.is_empty()}))
    }
    pub fn cancel(&self, id: &str) -> io::Result<Value> {
        let _g = self
            .gate
            .lock()
            .map_err(|_| fail("Activation journal unavailable"))?;
        let mut job = self.load(id)?;
        if matches!(job.phase, Phase::Complete) {
            return Err(fail(
                "This activation completed; disable its exact agent instead",
            ));
        }
        if matches!(job.phase, Phase::Cancelled) {
            return Ok(public_job(&job));
        }
        job.cancel_requested = true;
        job.phase = Phase::Cancelling;
        job.message = "Cancellation retained; exact owned-service cleanup remains pending".into();
        job.revision += 1;
        self.save(&job, false)?;
        Ok(public_job(&job))
    }
    pub fn resume(&self, id: &str) -> io::Result<Value> {
        let _g = self
            .gate
            .lock()
            .map_err(|_| fail("Activation journal unavailable"))?;
        let mut job = self.load(id)?;
        if !matches!(job.phase, Phase::NeedsAttention) {
            return Ok(public_job(&job));
        }
        job.phase = if job.cancel_requested {
            Phase::Cancelling
        } else {
            Phase::Observe
        };
        job.message = "Reconciling the same retained service operation".into();
        job.revision += 1;
        self.save(&job, false)?;
        Ok(public_job(&job))
    }
    pub(in crate::service) fn disable_pending(&self,agent_id:&str)->io::Result<bool>{Ok(self.disabling_agents.lock().map_err(|_|fail("Disable state is unavailable"))?.contains(agent_id))}
    pub(in crate::service) fn begin_disable(&self,agent_id:&str)->io::Result<NativeDisableGuard<'_>>{
        if !self.disabling_agents.lock().map_err(|_|fail("Disable state is unavailable"))?.insert(agent_id.to_owned()){return Err(fail("This agent is already settling an owner Disable"));}
        Ok(NativeDisableGuard{service:self,id:agent_id.to_owned()})
    }
    pub(in crate::service) fn stop_agent_work(&self,agent_id:&str)->io::Result<bool>{
        self.host.stop_work_for_removal(&[agent_id.to_owned()],&[])
    }
    pub fn disable(&self, agent_id: &str) -> io::Result<Value> {
        let _disable=self.begin_disable(agent_id)?;
        let registry=agents::inspect_readonly(&self.registry).map_err(fail)?.ok_or_else(||fail("Saved agent registry is absent"))?;
        let hash=registry["agents"].as_array().and_then(|rows|rows.iter().find(|row|row["id"]==agent_id)).and_then(|row|row["config_hash"].as_str()).ok_or_else(||fail("Saved agent configuration is absent"))?.parse::<Sha256Digest>().map_err(fail)?;
        agents::disable_if_current(&self.registry,agent_id,hash).map_err(fail)?;
        {
            let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
            // A Phase::Enable already holding the gate may have completed just
            // after the first registry update. Owner Disable wins on that same
            // configuration, then fences all earlier activation work.
            agents::disable_if_current(&self.registry,agent_id,hash).map_err(fail)?;
            for mut job in self.jobs()?.into_iter().filter(|job|job.agent_id==agent_id&&!job.phase.terminal()){
                job.cancel_requested=true;job.phase=Phase::Cancelling;job.message="Owner disabled eligibility; exact stop/cleanup is pending".into();job.revision+=1;self.save(&job,false)?;
            }
        }
        let pending=|message:String|{
            let stopped=self.stop_agent_work(agent_id);
            json!({"enabled":false,"agent_id":agent_id,"cleanup_pending":true,"work_settled":stopped.as_ref().is_ok_and(|settled|*settled),"cleanup_error":message,"stop_error":stopped.err().map(|error|error.to_string()),"service_retained":true})
        };
        let selected=match self.selected(agent_id){Ok(selected)=>selected,Err(error)=>return Ok(pending(error.to_string()))};
        if let Err(error)=self.host.verify(&selected.descriptor){return Ok(pending(error.to_string()));}
        let member = selected
            .descriptor
            .members
            .iter()
            .find(|m| m.agent_id == agent_id)
            .ok_or_else(|| fail("Selected service member absent"))?;
        if member.config_hash!=hash{return Ok(pending("Saved service descriptor belongs to an earlier allocation; eligibility is disabled".into()));}
        agents::disable_if_current(&self.registry, agent_id, member.config_hash)
            .map_err(|_| fail("The exact slot could not be disabled"))?;
        // Eligibility changes immediately. Stop uses the existing owner bridge
        // without holding this actor's gate, and settles exact chat effects.
        // Other members may continue using the same shared model process.
        let mut stop_error=None;
        let work_settled=match self.host.agent_idle(&selected.descriptor,agent_id){
            Ok(true)=>true,
            Ok(false)=>match self.stop_agent_work(agent_id){Ok(settled)=>settled,Err(error)=>{stop_error=Some(error.to_string());false}},
            Err(error)=>{stop_error=Some(error.to_string());false}
        };
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        agents::disable_if_current(&self.registry,agent_id,hash).map_err(fail)?;
        let rows = agents::inspect_readonly(&self.registry)
            .map_err(|_| fail("Shared service registry unavailable"))?
            .ok_or_else(|| fail("Selected slot registry absent"))?;
        let shared = rows["agents"].as_array().is_some_and(|rows| {
            rows.iter().any(|r| {
                r["enabled"] == true
                    && selected
                        .descriptor
                        .members
                        .iter()
                        .any(|m| r["id"] == m.agent_id)
            })
        });
        let jobs = self.jobs()?;
        let owns_pending = jobs.iter().any(|j| {
            j.service_id == selected.descriptor.service_id
                && j.owns_engine
                && j.start_requested
                && !j.cleanup_confirmed
        });
        let terminated: BTreeSet<_> = jobs
            .iter()
            .filter(|j| j.cleanup_confirmed && j.owns_engine && j.start_requested)
            .map(|j| j.operation_id.clone())
            .collect();
        let borrowed = jobs.iter().any(|j| {
            j.service_id == selected.descriptor.service_id
                && j.process.is_some()
                && !j.owns_engine
                && !terminated.contains(&j.operation_id)
        });
        for mut job in jobs {
            if job.service_id != selected.descriptor.service_id {
                continue;
            }
            if (!job.phase.terminal() && job.agent_id == agent_id)
                || (!shared
                    && job.owns_engine
                    && job.start_requested
                    && matches!(
                        job.phase,
                        Phase::Complete | Phase::Cancelled | Phase::Failed
                    ))
            {
                job.cancel_requested = true;
                job.phase = Phase::Cancelling;
                job.message = "Agent disabled; exact owned-service cleanup is pending".into();
                job.revision += 1;
                self.save(&job, false)?;
            }
        }
        // Preserve a shared engine for remaining enabled members. Cleanup is
        // deliberately an observed job; disabling alone never kills by name.
        Ok(
            json!({"enabled":false,"agent_id":agent_id,"service_retained":shared||(!owns_pending&&borrowed),"work_settled":work_settled,"stop_error":stop_error,"cleanup_pending":!work_settled||(!shared&&owns_pending)}),
        )
    }
    pub fn tick(&self) -> io::Result<()> {
        let _tick = match self.tick_gate.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(()),
            Err(_) => return Err(fail("Activation tick ownership unavailable")),
        };
        let jobs = {
            let _g = self
                .gate
                .lock()
                .map_err(|_| fail("Activation journal unavailable"))?;
            self.jobs()?
        };
        for job in jobs.into_iter().filter(|j| !j.phase.terminal()) {
            if let Err(_error) = self.advance(&job.id) {
                let _g = self
                    .gate
                    .lock()
                    .map_err(|_| fail("Activation journal unavailable"))?;
                let mut current = self.load(&job.id)?;
                if !matches!(
                    current.phase,
                    Phase::Complete | Phase::Cancelled | Phase::Failed
                ) {
                    current.failure_phase = Some(current.phase.clone());
                    if matches!(current.phase, Phase::Cancelling) {
                        current.phase = Phase::NeedsAttention;
                        current.message="Exact owned-service cleanup needs reconciliation; no unrelated process was stopped".into();
                    } else {
                        current.failure = true;
                        if (current.owns_engine && current.start_requested)
                            || (current.owns_binding && current.binding_requested)
                        {
                            current.cancel_requested = true;
                            current.phase = Phase::Cancelling;
                            current.message =
                                "Activation failed; cleanup of its exact owned effects is pending"
                                    .into();
                        } else {
                            current.phase = Phase::Failed;
                            current.cleanup_confirmed = true;
                            current.message =
                                "Activation failed before any owned launch or binding effect"
                                    .into();
                        }
                    }
                    current.revision += 1;
                    self.save(&current, false)?;
                }
            }
        }
        self.tick_removals()?;
        Ok(())
    }
    fn update(&self, id: &str, revision: u64, mut next: Job) -> io::Result<bool> {
        let _g = self
            .gate
            .lock()
            .map_err(|_| fail("Activation journal unavailable"))?;
        let current = self.load(id)?;
        if current.revision != revision {
            return Ok(false);
        }
        next.revision = revision + 1;
        self.save(&next, false)?;
        Ok(true)
    }
    fn advance(&self, id: &str) -> io::Result<()> {
        let job = {
            let _g = self
                .gate
                .lock()
                .map_err(|_| fail("Activation journal unavailable"))?;
            self.load(id)?
        };
        let selected = self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?
            .get(&job.service_id).cloned().ok_or_else(|| fail("Service descriptor no longer selected"))?;
        if selected.pin.sha256 != job.descriptor_sha256 {
            return Err(fail("Service descriptor generation changed"));
        }
        pinned(&selected.pin, true, MAX_JSON)?;
        self.host.verify(&selected.descriptor)?;
        if job.cancel_requested {
            return self.cleanup(&job, &selected);
        }
        if self.pending_qualification_blocks(&job.service_id)? || self.retiring_services.lock().map_err(|_|fail("Lifecycle retirement fence unavailable"))?.contains(&job.service_id) {return Ok(());}
        let (config, proof) = self.proof(&selected, &job.agent_id)?;
        if config != job.config_hash || proof != job.proof_sha256 {
            return Err(fail("Activation proof changed"));
        }
        let mut next = job.clone();
        match job.phase {
            Phase::Queued => {
                if let Some(id) = &job.dependency {
                    let _g = self
                        .gate
                        .lock()
                        .map_err(|_| fail("Activation journal unavailable"))?;
                    let previous = self.load(id)?;
                    match previous.phase {
                        Phase::Complete => {
                            next.operation_id = previous.operation_id;
                            next.process = previous.process;
                            next.phase = Phase::Observe;
                        }
                        Phase::Cancelled | Phase::Failed | Phase::NeedsAttention => {
                            return Err(fail(
                                "The preceding shared-service activation did not complete",
                            ));
                        }
                        _ => return Ok(()),
                    }
                } else {
                    next.phase = Phase::Observe;
                }
                next.message = "Checking the exact retained service and idle ownership".into();
            }
            Phase::WaitingIdle => {
                if !self.host.idle(&selected.descriptor)? {
                    return Ok(());
                }
                next.phase = Phase::Observe;
                next.message = "Reconciling the stable service operation before launch".into();
            }
            Phase::Observe => {
                match adapter(&selected, &job, "observe")? {
                    NativeServiceObservation::Absent {
                        operation_id,
                        definitive: true,
                    } if operation_id == job.operation_id => {
                        if !job.owns_engine {
                            let previous = self.jobs()?.into_iter().find(|j| j.operation_id == job.operation_id
                                && j.descriptor_sha256 == job.descriptor_sha256 && j.owns_engine && j.start_requested
                                && matches!(j.phase, Phase::Complete) && j.binding.is_some());
                            let previous = previous.ok_or_else(|| fail("Absent retained service has no exact owned generation to retire"))?;
                            next.dependency = Some(previous.id);
                            next.phase = Phase::RetiringGeneration;
                            next.message = "Retaining exact absent generation retirement before rebinding".into();
                            self.update(id, job.revision, next)?;
                            return Ok(());
                        }
                        if job.start_requested {
                            // The exact operation is settled absent. Do not replay a launch
                            // whose receipt was lost or whose model exited before readiness.
                            next.phase = Phase::Failed;
                            next.failure = true;
                            next.failure_phase = Some(Phase::Observe);
                            next.cleanup_confirmed = true;
                            next.message = "Model launch ended before readiness. No service process remains for this attempt. Enable the slot to start a new attempt.".into();
                            self.update(id, job.revision, next)?;
                            return Ok(());
                        }
                        if !self.host.idle(&selected.descriptor)? {
                            next.phase = Phase::WaitingIdle;
                            next.message="Waiting for the exact service group to become idle before a new launch".into();
                            self.update(id, job.revision, next)?;
                            return Ok(());
                        }
                        next.start_requested = true;
                        next.message =
                            "Launch intent retained before the bounded lifecycle operation".into();
                        if !self.update(id, job.revision, next.clone())? {
                            return Ok(());
                        }
                        let current = {
                            let _g = self
                                .gate
                                .lock()
                                .map_err(|_| fail("Activation journal unavailable"))?;
                            self.load(id)?
                        };
                        if current.cancel_requested {
                            return Ok(());
                        }
                        self.host.prepare_transport(&selected.descriptor)?;
                        match adapter(&selected, &current, "start") {
                            Ok(NativeServiceObservation::Starting { receipt }) => {
                                verify_process(&selected, &current, &receipt)?;
                                next = current.clone();
                                next.process = Some(receipt);
                                next.message = "Waiting for the exact owned model and relay to finish loading".into();
                                self.update(id, current.revision, next)?;
                            }
                            Ok(NativeServiceObservation::Running { receipt }) => {
                                verify_process(&selected, &current, &receipt)?;
                                next = current.clone();
                                next.process = Some(receipt);
                                next.phase = Phase::Readiness;
                                next.message =
                                    "Waiting for independent engine health and model identity"
                                        .into();
                                self.update(id, current.revision, next)?;
                            }
                            _ => {
                                // Start may have taken effect: retain Observe and same ID.
                                next = current.clone();
                                next.phase = Phase::Observe;
                                next.message="Launch response ambiguous; observing the same operation without replay".into();
                                self.update(id, current.revision, next)?;
                            }
                        }
                        return Ok(());
                    }
                    NativeServiceObservation::Running { receipt } => {
                        verify_process(&selected, &job, &receipt)?;
                        if job.process.as_ref().is_some_and(|p| p != &receipt) {
                            return Err(fail("Service process generation changed"));
                        }
                        next.process = Some(receipt);
                        next.phase = Phase::Readiness;
                        next.message =
                            "Waiting for independent engine health and model identity".into();
                    }
                    NativeServiceObservation::Starting { receipt } if job.start_requested => {
                        verify_process(&selected, &job, &receipt)?;
                        if job.process.as_ref().is_some_and(|prior|prior!=&receipt) {return Err(fail("Starting service process generation changed"));}
                        next.process=Some(receipt);
                        next.message="Waiting for the exact owned model and relay to finish loading".into();
                    }
                    _ => {
                        return Err(fail(
                            "Service operation could not be independently reconciled",
                        ));
                    }
                }
            }
            Phase::RetiringGeneration => {
                let previous_id = job.dependency.as_ref().ok_or_else(|| fail("Missing generation retirement identity"))?;
                let mut previous = self.load(previous_id)?;
                if previous.operation_id != job.operation_id || previous.descriptor_sha256 != job.descriptor_sha256
                    || !previous.owns_engine || !previous.start_requested || !matches!(previous.phase, Phase::Complete) {
                    return Err(fail("Retirement no longer names the exact owned generation"));
                }
                if !matches!(adapter(&selected, &previous, "observe")?, NativeServiceObservation::Absent { operation_id, definitive:true } if operation_id == previous.operation_id) {
                    return Err(fail("Exact old generation absence is not established"));
                }
                if !self.host.idle(&selected.descriptor)? { return Ok(()); }
                let request = binding_request(&selected, &previous)?;
                let receipt = previous.binding.as_ref().ok_or_else(|| fail("Missing old generation binding receipt"))?;
                verify_binding(&request, receipt)?;
                self.host.unbind(&request, receipt)?;
                // Retain retirement before choosing a new operation. Repeating this
                // phase after a crash is harmless: unbind is compare-and-swap/idempotent.
                previous.cleanup_confirmed = true;
                previous.message = "Exact owned generation definitively absent; binding retired".into();
                if !self.update(previous_id, previous.revision, previous.clone())? { return Ok(()); }
                for mut shared in self.jobs()?.into_iter().filter(|j| j.id != previous.id && j.id != job.id && j.operation_id == previous.operation_id && j.descriptor_sha256 == previous.descriptor_sha256 && j.phase.terminal()) {
                    shared.cleanup_confirmed = true;
                    shared.message = "Shared receipt belongs to the retained retired generation".into();
                    let revision = shared.revision;
                    if !self.update(&shared.id.clone(), revision, shared)? { return Ok(()); }
                }
                next.operation_id = uuid::Uuid::new_v4().to_string();
                next.owns_engine = true;
                next.process = None;
                next.dependency = None;
                next.phase = Phase::Observe;
                next.message = "Old generation retired; observing a fresh owned operation".into();
            }
            Phase::Readiness => {
                observe_exact(&selected, &job)?;
                let Some(observed) = readiness(&selected, &job)? else {
                    return Ok(());
                };
                next.readiness_sha256 = Some(digest(&observed)?);
                next.readiness = Some(observed);
                next.phase = Phase::Binding;
                next.message =
                    "Binding the observed process to the exact native factory profiles".into();
            }
            Phase::Binding => {
                observe_exact(&selected, &job)?;
                let request = binding_request(&selected, &job)?;
                if !job.binding_requested {
                    if let Some(receipt) = self.host.observe_binding(&request)? {
                        verify_binding(&request, &receipt)?;
                        next.binding = Some(receipt);
                        next.phase = Phase::Enable;
                        next.owns_binding = false;
                    } else {
                        next.binding_requested = true;
                        next.owns_binding = true;
                        next.message = "Factory binding intent retained before attachment".into();
                    }
                    self.update(id, job.revision, next)?;
                    return Ok(());
                }
                let receipt = match self.host.observe_binding(&request)? {
                    Some(receipt) => receipt,
                    None => self.host.bind(&request)?,
                };
                verify_binding(&request, &receipt)?;
                next.binding = Some(receipt);
                next.phase = Phase::Enable;
                next.message = "Verified binding retained; slot admission remains pending".into();
            }
            Phase::Enable => {
                observe_exact(&selected, &job)?;
                let request = binding_request(&selected, &job)?;
                verify_binding(
                    &request,
                    job.binding
                        .as_ref()
                        .ok_or_else(|| fail("Missing factory binding"))?,
                )?;
                let _g = self
                    .gate
                    .lock()
                    .map_err(|_| fail("Activation journal unavailable"))?;
                let current = self.load(id)?;
                if current.revision != job.revision || current.cancel_requested {
                    return Ok(());
                }
                if self.disable_pending(&job.agent_id)?{return Ok(());}
                agents::enable_if_current(
                    &self.registry,
                    &job.agent_id,
                    job.config_hash,
                    job.proof_sha256,
                )
                .map_err(|_| fail("The exact verified slot changed before admission"))?;
                next.phase = Phase::Complete;
                next.message =
                    "Native service binding is ready; exact measured slot enabled".into();
                next.revision += 1;
                self.save(&next, false)?;
                return Ok(());
            }
            Phase::Cancelling => return self.cleanup(&job, &selected),
            _ => return Ok(()),
        }
        self.update(id, job.revision, next)?;
        Ok(())
    }
    fn cleanup(&self, job: &Job, selected: &Selected) -> io::Result<()> {
        let rows = agents::inspect_readonly(&self.registry)
            .map_err(|_| fail("Could not verify shared service ownership"))?
            .ok_or_else(|| fail("Agent registry absent during cleanup"))?;
        let shared = rows["agents"].as_array().is_some_and(|rows| {
            rows.iter().any(|r| {
                r["enabled"] == true
                    && selected
                        .descriptor
                        .members
                        .iter()
                        .any(|m| r["id"] == m.agent_id)
            })
        });
        if shared {
            let mut next = job.clone();
            next.phase = if job.failure {
                Phase::Failed
            } else {
                Phase::Cancelled
            };
            next.retained_for_shared = true;
            next.message="Activation request settled; its verified service remains retained for enabled peers".into();
            self.update(&job.id, job.revision, next)?;
            return Ok(());
        }
        if ((job.binding_requested && job.owns_binding) || (job.owns_engine && job.start_requested))
            && !self.host.idle(&selected.descriptor)?
        {
            return Ok(());
        }
        if job.binding_requested && job.owns_binding {
            let request = binding_request(&selected, job)?;
            let observed = self.host.observe_binding(&request)?;
            if let Some(binding) = observed.as_ref().or(job.binding.as_ref()) {
                verify_binding(&request, binding)?;
                self.host.unbind(&request, binding)?;
            }
        }
        if job.owns_engine && job.start_requested {
            match adapter(&selected, job, "observe")? {
                NativeServiceObservation::Running { receipt } | NativeServiceObservation::Starting { receipt } => {
                    verify_process(&selected, job, &receipt)?;
                    if job.process.as_ref().is_some_and(|p| p != &receipt) {
                        return Err(fail("Refusing cleanup of another process generation"));
                    }
                    if !matches!(adapter(&selected,job,"stop")?,NativeServiceObservation::Absent{ref operation_id,definitive:true}if operation_id==&job.operation_id)
                    {
                        return Err(fail("Owned service termination was not confirmed"));
                    }
                }
                NativeServiceObservation::Absent {
                    operation_id,
                    definitive: true,
                } if operation_id == job.operation_id => {}
                NativeServiceObservation::Exited { receipt } => {
                    verify_process(&selected, job, &receipt)?
                }
                _ => return Err(fail("Owned service cleanup is ambiguous")),
            }
        }
        let mut next = job.clone();
        next.phase = if job.failure {
            Phase::Failed
        } else {
            Phase::Cancelled
        };
        next.cleanup_confirmed = true;
        next.retained_for_shared = false;
        next.message = "Owned-effect cleanup reconciled; no unrelated process was stopped".into();
        self.update(&job.id, job.revision, next)?;
        Ok(())
    }
}
fn binding_request(selected: &Selected, job: &Job) -> io::Result<NativeServiceBindingRequest> {
    let request = NativeServiceBindingRequest {
        descriptor_sha256: selected.pin.sha256,
        service: selected.descriptor.clone(),
        process: job
            .process
            .clone()
            .ok_or_else(|| fail("Missing owned process receipt"))?,
        readiness_sha256: job
            .readiness_sha256
            .ok_or_else(|| fail("Missing independent readiness receipt"))?,
        readiness: job
            .readiness
            .clone()
            .ok_or_else(|| fail("Missing independent readiness observation"))?,
    };
    if digest(&request.readiness)? != request.readiness_sha256
        || request.readiness.descriptor_sha256 != request.descriptor_sha256
        || request.readiness.process_sha256 != digest(&request.process)?
    {
        return Err(fail("Independent readiness observation identity changed"));
    }
    Ok(request)
}
fn verify_process(
    selected: &Selected,
    job: &Job,
    receipt: &NativeServiceProcessReceipt,
) -> io::Result<()> {
    if receipt.version != 1
        || receipt.operation_id != job.operation_id
        || receipt.service_id != job.service_id
        || (receipt.descriptor_sha256 != selected.pin.sha256
            && selected.descriptor.retained_process.as_ref() != Some(receipt))
        || receipt.engine_identity_sha256 != selected.descriptor.engine_identity_sha256
        || receipt.process_id == 0
        || receipt.start_identity.is_empty()
        || receipt.start_identity.len() > 4096
        || receipt.start_identity.chars().any(char::is_control)
    {
        return Err(fail(
            "Lifecycle adapter returned another service or process generation",
        ));
    }
    Ok(())
}
fn observe_exact(selected: &Selected, job: &Job) -> io::Result<()> {
    match adapter(&selected, job, "observe")? {
        NativeServiceObservation::Running { receipt } => {
            verify_process(&selected, job, &receipt)?;
            if job.process.as_ref() != Some(&receipt) {
                return Err(fail("Service process generation changed after launch"));
            }
            Ok(())
        }
        _ => Err(fail("Observed model service is no longer running")),
    }
}
fn verify_binding(
    request: &NativeServiceBindingRequest,
    receipt: &NativeServiceBindingReceipt,
) -> io::Result<()> {
    let expected = request
        .service
        .members
        .iter()
        .map(|m| (m.agent_id.clone(), m.runtime_manifest_sha256))
        .collect::<BTreeMap<_, _>>();
    if receipt.version != 1
        || receipt.descriptor_sha256 != request.descriptor_sha256
        || receipt.process_sha256 != digest(&request.process)?
        || receipt.readiness_sha256 != request.readiness_sha256
        || receipt.runtime_bindings != expected
    {
        return Err(fail(
            "Native factory binding does not match observed runtime authority",
        ));
    }
    Ok(())
}
fn adapter(selected: &Selected, job: &Job, action: &str) -> io::Result<NativeServiceObservation> {
    pinned(
        &selected.descriptor.adapter.executable,
        false,
        256 * 1024 * 1024,
    )?;
    for pin in &selected.descriptor.adapter.supporting_files {
        pinned(pin, true, 256 * 1024 * 1024)?;
    }
    let a = &selected.descriptor.adapter;
    let spec = BoundedCommandSpec {
        program: a.executable.path.clone(),
        arguments: a.arguments.iter().map(OsString::from).collect(),
        environment: a
            .environment
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect(),
        current_directory: a.working_directory.clone(),
        timeout: Duration::from_millis(a.operation_timeout_ms),
        terminate_grace: Duration::from_secs(2),
        readiness_timeout: Duration::from_secs(1),
        readiness_prefix: None,
        max_stdout_bytes: 128 * 1024,
        max_stderr_bytes: 16 * 1024,
    };
    let mut child = BoundedChild::spawn(&spec)
        .map_err(|_| fail("Pinned native lifecycle adapter could not start"))?;
    let input = serde_json::to_vec(
        &json!({"version":1,"action":action,"operation_id":job.operation_id,"service_id":job.service_id,"descriptor_sha256":selected.pin.sha256,"engine_identity_sha256":selected.descriptor.engine_identity_sha256,"members":selected.descriptor.members,"process":job.process}),
    )?;
    child
        .release(&input)
        .map_err(|_| fail("Native lifecycle input did not settle"))?;
    let result = child
        .wait(&mut || false)
        .map_err(|_| fail("Native lifecycle adapter did not settle"))?;
    if !result.passed() || result.stdout.truncated {
        // A reboot is definitive absence for this exact local generation even
        // when its historical launch files are no longer installed. Never use
        // this observation to admit a start or infer absence in the same boot.
        #[cfg(windows)]
        if matches!(action, "observe" | "stop") {
            if let Some(process) = &job.process {
                verify_process(selected, job, process)?;
                if let Some(arguments) = wsl_boot_probe_arguments(a, &process.start_identity) {
                    let probe = BoundedCommandSpec {
                        arguments: arguments.into_iter().map(OsString::from).collect(),
                        max_stdout_bytes: 128,
                        ..spec.clone()
                    };
                    let mut child = BoundedChild::spawn(&probe).map_err(fail)?;
                    child.release(b"\n").map_err(fail)?;
                    let observed = child.wait(&mut || false).map_err(fail)?;
                    if observed.passed() && !observed.stdout.truncated {
                        if let Ok(boot) = std::str::from_utf8(&observed.stdout.retained_bytes()) {
                            if different_linux_boot(&process.start_identity, boot.trim()) {
                                return Ok(NativeServiceObservation::Absent {
                                    operation_id: job.operation_id.clone(), definitive: true,
                                });
                            }
                        }
                    }
                }
            }
        }
        return Err(fail(
            "Native lifecycle operation failed or returned an oversized receipt",
        ));
    }
    serde_json::from_slice(&result.stdout.retained_bytes())
        .map_err(|_| fail("Invalid native lifecycle operation receipt"))
}

#[cfg(windows)]
fn wsl_boot_probe_arguments(adapter: &NativeServiceAdapter, birth: &str) -> Option<Vec<String>> {
    let args = &adapter.arguments;
    if !adapter.executable.path.file_name()?.to_str()?.eq_ignore_ascii_case("wsl.exe")
        || args.len() < 6 || args[0] != "--distribution" || args[2] != "--user"
        || args[4] != "--exec" || !args.iter().any(|a| a == "--lifecycle-admission")
        || !different_linux_boot(birth, "00000000-0000-0000-0000-000000000000")
        || args[1].starts_with('-') || args[3].starts_with('-')
    { return None; }
    Some(vec![args[0].clone(), args[1].clone(), args[2].clone(), args[3].clone(),
        "--exec".into(), "/bin/cat".into(), "/proc/sys/kernel/random/boot_id".into()])
}

#[cfg(windows)]
fn different_linux_boot(birth: &str, current: &str) -> bool {
    let Some((old, ticks)) = birth.split_once(':') else { return false; };
    !ticks.is_empty() && ticks.bytes().all(|b| b.is_ascii_digit())
        && uuid::Uuid::parse_str(old).is_ok_and(|id| id.to_string() == old && !id.is_nil())
        && uuid::Uuid::parse_str(current).is_ok_and(|id| id.to_string() == current)
        && old != current
}
fn readiness(selected: &Selected, job: &Job) -> io::Result<Option<NativeServiceReadinessReceipt>> {
    let mut client = UnixSseClient::new_connector(ConnectorSseClientConfig {
        address: selected.descriptor.readiness.address,
        request_timeout: Duration::from_secs(5),
        poll_interval: Duration::from_millis(25),
        limits: UnixSseLimits::default(),
    })
    .map_err(|_| fail("Invalid retained readiness connector"))?;
    if let Some(pin) = &selected.descriptor.readiness.bearer_token_file {
        let bytes = pinned(pin, true, 16 * 1024)?;
        let token = String::from_utf8(bytes)
            .map_err(|_| fail("Retained readiness credential is invalid"))?;
        client
            .set_bearer_token(token.trim().to_owned())
            .map_err(|_| fail("Retained readiness credential is unavailable"))?;
    }
    let health = match client.get_json("/health", &mut || false) {
        Ok(reply) => reply,
        Err(_) => return Ok(None),
    };
    if health.status_code != 200 {
        return Ok(None);
    }
    let models = match client.get_json("/v1/models", &mut || false) {
        Ok(reply) => reply,
        Err(_) => return Ok(None),
    };
    if models.status_code != 200 {
        return Ok(None);
    }
    if !models.body["data"].as_array().is_some_and(|models| {
        models
            .iter()
            .any(|m| m["id"] == selected.descriptor.readiness.model_alias)
    }) {
        return Err(fail(
            "The ready model endpoint returned another model identity",
        ));
    }
    Ok(Some(NativeServiceReadinessReceipt {
        version: 1,
        descriptor_sha256: selected.pin.sha256,
        process_sha256: digest(
            job.process
                .as_ref()
                .ok_or_else(|| fail("Missing observed service process"))?,
        )?,
        address: selected.descriptor.readiness.address,
        model_alias: selected.descriptor.readiness.model_alias.clone(),
        health: health.body,
        models: models.body,
        observed_ms: jiff::Timestamp::now().as_millisecond(),
    }))
}
fn public_job(job: &Job) -> Value {
    let error_code = job.failure_phase.as_ref().map(|phase| match phase {
        Phase::Queued => "activation_selection_changed",
        Phase::Observe => "activation_process_observation_failed",
        Phase::Readiness => "activation_model_readiness_failed",
        Phase::Binding => "activation_factory_binding_failed",
        Phase::Enable => "activation_slot_admission_failed",
        Phase::Cancelling => "activation_owned_cleanup_unconfirmed",
        _ => "activation_state_failed",
    });
    json!({"id":job.id,"kind":"activate","ids":[job.agent_id],"service_id":job.service_id,"status":match job.phase{Phase::Complete=>"complete",Phase::Cancelled=>"cancelled",Phase::Failed=>"failed",Phase::NeedsAttention=>"needs_attention",Phase::WaitingIdle=>"waiting_idle",Phase::Readiness=>"loading",Phase::Cancelling=>"cancelling",_=>"working"},"phase":job.phase,"message":job.message,"error_code":error_code,"revision":job.revision,"operation_id":job.operation_id,"process_observed":job.process.is_some(),"admission_committed":matches!(job.phase,Phase::Complete),"retained_for_shared":job.retained_for_shared,"borrowed_process":!job.owns_engine&&job.process.is_some(),"cleanup_confirmed":job.cleanup_confirmed,"inference_started":false})
}

#[cfg(test)]
#[path = "native_agent_activation_tests.rs"]
mod tests;
