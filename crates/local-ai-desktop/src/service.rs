//! Native desktop service ownership and authenticated transport.
//!
//! This is the migration candidate's control boundary, not a second tool
//! executor. Existing Rust state machines execute in this process. The complete
//! chat/tool runtime and frontend routes must be assembled before installation;
//! health/status deliberately do not advertise a qualified desktop platform.

mod http;
mod owner;
pub(crate) use owner::NativeAgentServiceDescriptor;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
#[path = "service/runtime_refresh.rs"]
mod runtime_refresh;
pub use owner::NativeOwnerLibraryBinding;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use owner::NativeChatIngressBinding;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use owner::NativeOwnerRuntimeRoster;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use owner::{NativeSkillComparisonService,NativeSkillComparisonExecutor};
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use owner::native_skill_comparisons;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub use owner::NativeAgentActivationService;
pub(crate) use owner::{NativeServiceProcessReceipt,NativeServiceReadinessReceipt};

use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fmt::Write as FmtWrite,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

const LOCK_FILE: &str = "native-service.lock";
const TOKEN_FILE: &str = "native-service.key";
const DESCRIPTOR_FILE: &str = "native-service.json";
const SERVICE: &str = "local-ai-native-desktop-candidate";
const EXIT_FILE: &str = "native-service-exit.json";
const MAX_CLIENTS: usize = 16;

/// Public rendezvous metadata. A retained file alone does not prove liveness:
/// the client must authenticate to this endpoint and match the instance ID.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceDescriptor {
    pub service: String,
    pub protocol_version: u32,
    pub instance_id: String,
    pub address: SocketAddr,
    pub process_id: u32,
}

/// A successful explicit exit is distinct from an unexpected service loss.
/// Existing windows must not revive this instance through automatic recovery.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceExitRecord {
    pub service: String,
    pub protocol_version: u32,
    pub instance_id: String,
    pub requested_at_ms: i64,
}

/// One native desktop authority per private state directory. Keeping this
/// object alive retains the OS file lock; stale PID/descriptor files never veto
/// a successor. No installed runtime, project or model is selected implicitly.
pub struct NativeService {
    root: Root,
    ownership: File,
    listener: TcpListener,
    token: String,
    descriptor: ServiceDescriptor,
    owner_api: Option<Arc<owner::OwnerApi>>,
    frontend: Option<Arc<crate::frontend_assets::FrontendAssets>>,
    memory_sync: Option<Arc<crate::native_memory_sync_owner::OwnerMemorySyncApi>>,
    chat_startup_sha256: Option<local_ai_core::Sha256Digest>,
    memory_sync_startup_sha256: Option<local_ai_core::Sha256Digest>,
}

/// Backend-only registration handle kept by the chat coordinator while the
/// HTTP listener owns the service. It grants no filesystem or model authority.
#[derive(Clone)]
pub struct NativeChatActivityRegistry {
    owner: Arc<owner::OwnerApi>,
}
impl NativeChatActivityRegistry {
    pub fn register(
        &self,
        chat_id: &str,
        activity: Arc<crate::native_activity::NativeActivityStore>,
    ) -> io::Result<()> {
        self.owner.register_activity(chat_id, activity)
    }
}

impl NativeService {
    /// The state parent must already exist. This avoids claiming or changing
    /// permissions on an arbitrary existing folder during candidate startup.
    pub fn bind(state: &Path, address: SocketAddr) -> io::Result<Self> {
        if !address.ip().is_loopback() || !state.is_absolute() {
            return Err(invalid(
                "Select an absolute private state folder and loopback address",
            ));
        }
        if !state.exists() {
            let parent = state
                .parent()
                .ok_or_else(|| invalid("Missing state parent"))?;
            if !local_ai_host::is_canonical_path(parent)? {
                return Err(invalid("State parent must be canonical"));
            }
            match private_fs::create_directory(state) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
        if !local_ai_host::is_canonical_path(state)? || !private_fs::is_owner_private(state)? {
            return Err(invalid("State must be a canonical owner-private directory"));
        }
        let root = Root::open(state)?;
        match root.create_private_child(LOCK_FILE, false) {
            Ok(file) => {
                file.sync_all()?;
                private_fs::sync_directory(root.path())?;
            }
            Err(local_ai_host::filesystem::OpenError::Io(error))
                if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io::Error::other(error)),
        }
        let (_, before) = root.open_read(LOCK_FILE).map_err(io::Error::other)?;
        if before.links != 1 || !private_fs::is_owner_private(&root.path().join(LOCK_FILE))? {
            return Err(invalid("Invalid native ownership file"));
        }
        let ownership = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.path().join(LOCK_FILE))?;
        let current = file_state(&ownership)?;
        if (before.device, before.inode) != (current.device, current.inode) {
            return Err(invalid("Native ownership file changed during startup"));
        }
        ownership.try_lock().map_err(|error| {
            io::Error::other(format!(
                "Native desktop state is already owned or unavailable: {error}"
            ))
        })?;
        let token = load_or_create_token(&root)?;
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let descriptor = ServiceDescriptor {
            service: SERVICE.into(),
            protocol_version: 1,
            instance_id: uuid::Uuid::now_v7().to_string(),
            address: listener.local_addr()?,
            process_id: std::process::id(),
        };
        publish_descriptor(&root, &descriptor)?;
        Ok(Self {
            root,
            ownership,
            listener,
            token,
            descriptor,
            owner_api: None,
            frontend: None,
            memory_sync: None,
            memory_sync_startup_sha256: None,
            chat_startup_sha256: None,
        })
    }

    /// Attach metadata to the explicit native platform root. Reading the UI
    /// registry creates no conversation, goal, inference or project copy.
    pub fn with_owner_registry(mut self, platform_state: &Path, host_id: &str) -> io::Result<Self> {
        if self.owner_api.is_some() {
            return Err(invalid("Owner metadata was already configured"));
        }
        let path = self.root.path().join("owner-ui");
        if !path.exists() {
            private_fs::create_directory(&path)?;
        }
        let registry =
            crate::owner_ui_registry::OwnerUiRegistry::open(&path, platform_state, host_id)
                .map_err(|_| invalid("Invalid native owner metadata binding"))?;
        self.owner_api = Some(Arc::new(owner::OwnerApi::new(
            registry,
            host_id.into(),
            platform_state.canonicalize()?,
            self.root.path().to_path_buf(),
        )));
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if let Some(owner)=self.owner_api.as_ref() {
            if let Some(frontend)=self.frontend.as_ref(){owner.attach_device_frontend(frontend.clone())?;}
            if let Err(error)=owner.attach_device_listener(Arc::downgrade(owner)) {
                eprintln!("Paired-device listener is unavailable: {error}");
            }
            if let Err(error)=owner.attach_device_relays(Arc::downgrade(owner)) {
                eprintln!("Paired inference connections are unavailable: {error}");
            }
        }
        Ok(self)
    }

    /// Serve the retained UI without changing its theme, scripts or assets.
    /// Public asset access grants no API authority and starts no inference.
    pub fn with_frontend_assets(mut self, assets_root: &Path) -> io::Result<Self> {
        if self.frontend.is_some() {
            return Err(invalid("Frontend assets were already configured"));
        }
        let frontend = crate::frontend_assets::FrontendAssets::open(assets_root)
            .map_err(|_| invalid("Could not bind the complete native frontend asset inventory"))?;
        self.frontend = Some(Arc::new(frontend));
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if let (Some(owner),Some(frontend))=(self.owner_api.as_ref(),self.frontend.as_ref()) {owner.attach_device_frontend(frontend.clone())?;}
        Ok(self)
    }

    /// Trusted desktop selection, never a path supplied by a browser request.
    pub fn with_owner_library(self, binding: NativeOwnerLibraryBinding) -> io::Result<Self> {
        self.owner_api.as_ref().ok_or_else(|| invalid("Configure native owner metadata first"))?
            .attach_library(binding)?;
        Ok(self)
    }

    /// Complete runtime attachment is an explicit backend startup choice,
    /// independent of inference locality and never supplied by a web request.
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub fn with_chat_ingress(self, binding: NativeChatIngressBinding) -> io::Result<Self> {
        binding.coordinator.bind_owner_registry(&self.root.path().join("owner-ui"))?;
        self.owner_api.as_ref().ok_or_else(|| invalid("Configure native owner metadata first"))?
            .attach_chat_ingress(binding)?;
        if let Some(owner) = self.owner_api.as_ref() {
            if let Err(error) = owner.recover_device_setup() {
                owner.record_connector_source_problem("saved paired device setup", &error.to_string());
            }
        }
        Ok(self)
    }
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub fn with_skill_comparisons(self, service:Arc<NativeSkillComparisonService>)->io::Result<Self> {
        let owner=self.owner_api.as_ref().ok_or_else(||invalid("Configure native owner metadata first"))?;
        let expected=self.owner_api.as_ref().and_then(|owner|owner.chat_ingress())
            .ok_or_else(||invalid("Attach the verified native runtime before skill comparisons"))?
            .coordinator.desktop_state_root().join("skill-comparisons");
        if service.root().canonicalize()?!=expected.canonicalize()? {
            return Err(invalid("Skill comparisons must retain their selected desktop custody"));
        }
        let mut slot=owner.skill_comparisons.lock().map_err(|_|invalid("Skill comparison selection unavailable"))?;
        if slot.is_some(){return Err(invalid("Native skill comparisons already selected"));}
        *slot=Some(service);
        drop(slot);
        Ok(self)
    }

    /// Bind comparisons to the same verified complete startup as owner chats.
    /// This creates only private queue custody; no comparison or model starts.
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub fn with_native_skill_comparisons(self) -> io::Result<Self> {
        let owner = self.owner_api.as_ref().ok_or_else(|| invalid("Configure native owner metadata first"))?;
        let service = owner.prepare_native_skill_comparisons()?;
        self.with_skill_comparisons(service)
    }
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub fn with_agent_activation_service(self,service:Arc<NativeAgentActivationService>)->io::Result<Self> {
        self.owner_api.as_ref().ok_or_else(||invalid("Configure native owner metadata first"))?.attach_agent_activation_service(service)?;
        Ok(self)
    }
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub fn with_native_agent_activations(self)->io::Result<Self> {
        let service=self.owner_api.as_ref().ok_or_else(||invalid("Configure native owner metadata first"))?.prepare_native_agent_activations()?;
        match service {Some(service)=>self.with_agent_activation_service(service),None=>Ok(self)}
    }
    /// Trusted, private startup catalog only. Browser connector requests choose
    /// saved IDs and never provide executable adapters or profile artifact paths.
    #[cfg(windows)]
    pub fn with_native_connector_setup_sources(self,pin:&crate::native_runtime_profile::NativeSupportingEvidence)->io::Result<Self>{
        let owner=self.owner_api.as_ref().ok_or_else(||invalid("Configure native owner metadata first"))?;
        let service=match owner.prepare_connector_jobs_from_pin(pin){
            Ok(service)=>service,
            Err(error)=>{
                // A broken model-host recipe must not take the owner's entire
                // UI, saved chats and other support services offline.
                owner.record_connector_source_problem(&pin.path.display().to_string(),&error.to_string());
                return Ok(self);
            }
        };
        let bytes=std::fs::read(&pin.path)?;
        if local_ai_core::Sha256Digest::hash(&bytes)!=pin.sha256{return Err(invalid("Setup catalog changed before retention"));}
        let root=owner.connector_catalog_root();
        if !root.exists(){local_ai_host::private_fs::create_directory(&root)?;}
        let directory=local_ai_host::filesystem::Root::open(&root)?;
        if !local_ai_host::private_fs::is_owner_private(directory.path())?{return Err(invalid("Native setup catalog requires private desktop custody"));}
        let name=format!("source-{}.json",pin.sha256);
        let retained=crate::native_runtime_profile::NativeSupportingEvidence{path:directory.path().join(&name),sha256:pin.sha256};
        if retained.path.exists(){if local_ai_core::Sha256Digest::hash(&std::fs::read(&retained.path)?)!=retained.sha256{return Err(invalid("Immutable setup catalog changed"));}}
        else{crate::private_state::atomic_new(&directory,&name,&bytes)?;}
        owner.attach_connector_job_service(service.clone())?;
        crate::private_state::atomic_pointer(&directory,"current.json",&serde_json::to_vec(&retained)?)?;
        if let Err(error)=service.restore_admissions(){owner.record_connector_source_problem("saved model admissions",&error.to_string());}
        if let Err(error)=service.recover(){owner.record_connector_source_problem("saved connector recovery",&error.to_string());}
        Ok(self)
    }
    /// Reopens only previously explicit owner setup/qualification operations.
    /// No catalog means no inferred model recipe and no automatic installation.
    #[cfg(windows)]
    pub fn with_native_connector_jobs(self)->io::Result<Self>{
        let Some(owner)=self.owner_api.as_ref()else{return Ok(self)};
        if owner.chat_ingress().is_none(){return Ok(self);}
        let path=owner.connector_catalog_root().join("current.json");
        match std::fs::symlink_metadata(&path){Err(e)if e.kind()==io::ErrorKind::NotFound=>return Ok(self),Err(e)=>return Err(e),Ok(_)=>()}
        let result=(||->io::Result<crate::native_runtime_profile::NativeSupportingEvidence>{
            if !local_ai_host::private_fs::is_owner_private(&path)?{return Err(invalid("Native setup catalog pointer custody changed"));}
            let directory=local_ai_host::filesystem::Root::open(path.parent().unwrap())?;
            let(mut file,before)=directory.open_read("current.json").map_err(io::Error::other)?;
            if before.links!=1||before.size<1||before.size>16384{return Err(invalid("Native setup catalog pointer exceeds its custody bound"));}
            let mut bytes=vec![];std::io::Read::take(&mut file,16385).read_to_end(&mut bytes)?;
            if local_ai_host::filesystem::file_state(&file)?!=before{return Err(invalid("Native setup catalog pointer changed while read"));}
            serde_json::from_slice(&bytes).map_err(io::Error::other)
        })();
        match result{Ok(pin)=>self.with_native_connector_setup_sources(&pin),Err(error)=>{owner.record_connector_source_problem(&path.display().to_string(),&error.to_string());Ok(self)}}
    }

    /// Public non-secret identity of the startup document already verified by
    /// trusted startup. Reuse must match it, rather than attaching a configured
    /// window to a different model/resource selection at the same state root.
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub fn with_chat_startup_identity(mut self, digest: local_ai_core::Sha256Digest) -> io::Result<Self> {
        if self.chat_startup_sha256.is_some() || digest.as_bytes().iter().all(|b| *b == 0)
            || self.owner_api.as_ref().and_then(|api| api.chat_ingress()).is_none() {
            return Err(invalid("Attach and verify native chat startup before its identity"));
        }
        self.chat_startup_sha256=Some(digest);
        Ok(self)
    }

    /// Attach only an existing backend-owned chat projection. This never opens
    /// a task or an evidence root from an HTTP request and starts no inference.
    pub fn register_chat_activity(
        &self,
        chat_id: &str,
        activity: Arc<crate::native_activity::NativeActivityStore>,
    ) -> io::Result<()> {
        self.owner_api
            .as_ref()
            .ok_or_else(|| invalid("Owner metadata is not configured"))?
            .register_activity(chat_id, activity)
    }

    /// Explicit execution-desktop library only. A status read never enrolls or
    /// pairs a library, and inference hosts receive no library capability.
    pub fn with_memory_sync(
        mut self,
        binding: crate::native_memory_sync_owner::OwnerMemorySyncBinding,
    ) -> io::Result<Self> {
        let selected=self.owner_api.as_ref().ok_or_else(||invalid("Configure the execution owner library first"))?.selected_library()?;
        let sync_root=Root::open(&binding.library_root)?;
        if sync_root.path()!=selected.root.as_path() {return Err(invalid("Memory synchronization must use the agents' exact selected owner library"));}
        if self.memory_sync.is_some()
            || !self.owner_api.as_ref().is_some_and(|owner| {
                owner.binding()["execution_host_id"].as_str()
                    == Some(binding.execution_host_id.as_str())
            })
        {
            return Err(invalid(
                "Select the configured execution desktop for memory synchronization",
            ));
        }
        self.memory_sync = Some(Arc::new(
            crate::native_memory_sync_owner::OwnerMemorySyncApi::new(binding)?.with_knowledge_scopes(selected.project_scopes)?,
        ));
        Ok(self)
    }

    /// Startup-only explicit selection; HTTP callers cannot select a library path.
    pub fn with_memory_sync_from_pin(self,pin:&crate::native_runtime_profile::NativeSupportingEvidence)->io::Result<Self> {
        let mut service=self.with_memory_sync(crate::native_memory_sync_owner::load_startup_binding(pin)?)?;
        service.memory_sync_startup_sha256=Some(pin.sha256);
        Ok(service)
    }

    pub fn chat_activity_registry(&self) -> io::Result<NativeChatActivityRegistry> {
        Ok(NativeChatActivityRegistry {
            owner: self
                .owner_api
                .clone()
                .ok_or_else(|| invalid("Owner metadata is not configured"))?,
        })
    }

    #[must_use]
    pub fn descriptor(&self) -> &ServiceDescriptor {
        &self.descriptor
    }

    /// Credential access is explicit. Never include this value in logs, public
    /// health, command-line arguments, error responses or rendezvous metadata.
    #[must_use]
    pub fn owner_token(&self) -> &str {
        &self.token
    }

    /// Keep serving without a UI window. Explicit owner exit stops accepting
    /// and drains requests already in flight before releasing OS ownership.
    /// Model/tool lifecycle quiescence is added with the complete runtime.
    pub fn serve(self) -> io::Result<()> {
        let stop = Arc::new(AtomicBool::new(false));
        let preserve_owned_jobs = Arc::new(AtomicBool::new(false));
        let api = Arc::new(ControlApi {
            root: self.root.path().to_path_buf(),
            token: self.token.clone(),
            descriptor: self.descriptor.clone(),
            stop: Arc::clone(&stop),
            preserve_owned_jobs: Arc::clone(&preserve_owned_jobs),
            owner_api: self.owner_api.clone(),
            frontend: self.frontend.clone(),
            memory_sync: self.memory_sync.clone(),
            chat_startup_sha256: self.chat_startup_sha256,
            memory_sync_startup_sha256: self.memory_sync_startup_sha256,
        });
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        let scheduler = self.owner_api.as_ref().filter(|owner| owner.scheduler_available()).map(|owner| {
            let owner = owner.clone();
            let stop = stop.clone();
            thread::spawn(move || {
                let mut next = std::time::Instant::now();
                while !stop.load(Ordering::Acquire) {
                    if std::time::Instant::now() >= next {
                        let _ = owner.tick_schedules();
                        let _ = owner.tick_teams();
                        if let Some(activation)=owner.agent_activation_service(){let _=activation.tick();}
                        let _=owner.tick_pending_owner_starts();
                        if let Some(comparison)=owner.skill_comparisons.lock().ok().and_then(|selected|selected.clone()) {
                            let _=comparison.tick();
                        }
                        next = std::time::Instant::now() + Duration::from_secs(1);
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            })
        });
        let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
        let mut listener_error = None;
        while !stop.load(Ordering::Acquire) {
            let mut index = 0;
            while index < workers.len() {
                if workers[index].is_finished() {
                    let _ = workers.swap_remove(index).join();
                } else {
                    index += 1;
                }
            }
            if workers.len() == MAX_CLIENTS {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            match self.listener.accept() {
                Ok((stream, peer)) if peer.ip().is_loopback() => {
                    // Windows accepts inherit the listener's nonblocking mode;
                    // Linux accepts do not. Body deadlines need blocking reads
                    // on both, otherwise a fragmented request is abandoned at
                    // the first temporarily empty receive buffer.
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let api = Arc::clone(&api);
                    workers.push(thread::spawn(move || {
                        let _ = http::serve(stream, &api);
                    }));
                }
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) => {
                    listener_error = Some(error);
                    break;
                }
            }
        }
        stop.store(true, Ordering::Release);
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        let chat_ingress = self.owner_api.as_ref().and_then(|api| api.chat_ingress());
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if let Some(ingress) = &chat_ingress {
            // Fence pending launches before joining handlers that might still
            // be preparing a profile. Listener failure uses the same cleanup.
            ingress.coordinator.shutdown();
        }
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if let Some(scheduler) = scheduler { let _ = scheduler.join(); }
        for worker in workers {
            let _ = worker.join();
        }
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if let Some(ingress) = chat_ingress {
            // Keep ownership until the foreground threads report that their
            // canonical cancellation/recovery boundary has settled. This says
            // nothing about retained, intentionally detached background jobs.
            while !ingress.coordinator.is_quiescent() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        #[cfg(windows)]
        if !preserve_owned_jobs.load(Ordering::Acquire) {
            if let Some(owner)=&self.owner_api {
                let result=owner.stop_all_owned_jobs().unwrap_or_else(|e|json!({"complete":false,"error":e.to_string()}));
                publish_private_record(&self.root,"owned-jobs-exit.json",&result)?;
            }
        }
        self.ownership.sync_all()?;
        listener_error.map_or(Ok(()), Err)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn publish_descriptor(root: &Root, descriptor: &ServiceDescriptor) -> io::Result<()> {
    publish_private_record(root, DESCRIPTOR_FILE, descriptor)
}

fn publish_private_record(root: &Root, name: &str, record: &impl Serialize) -> io::Result<()> {
    if root.path().join(name).exists() {
        let (_, state) = root.open_read(name).map_err(io::Error::other)?;
        if state.links != 1 || !private_fs::is_owner_private(&root.path().join(name))? {
            return Err(invalid("Invalid native service record"));
        }
    }
    let stage = format!("native-service-{}.pending", uuid::Uuid::now_v7());
    let result = (|| {
        let mut file = root
            .create_private_child(&stage, false)
            .map_err(io::Error::other)?;
        file.write_all(&serde_json::to_vec(record)?)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        root.replace_child(&stage, name).map_err(io::Error::other)?;
        #[cfg(unix)]
        std::fs::rename(root.path().join(&stage), root.path().join(name))?;
        private_fs::sync_directory(root.path())
    })();
    if result.is_err() {
        let _ = root.remove_child(&stage);
    }
    result
}

fn load_or_create_token(root: &Root) -> io::Result<String> {
    if !root.path().join(TOKEN_FILE).exists() {
        let mut random = [0_u8; 32];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        let mut token = String::with_capacity(64);
        for byte in random {
            write!(&mut token, "{byte:02x}").map_err(io::Error::other)?;
        }
        let stage = format!("native-key-{}.pending", uuid::Uuid::now_v7());
        let result = (|| {
            let mut file = root
                .create_private_child(&stage, false)
                .map_err(io::Error::other)?;
            file.write_all(token.as_bytes())?;
            file.sync_all()?;
            drop(file);
            root.rename_child_no_replace(&stage, TOKEN_FILE)
                .map_err(io::Error::other)?;
            private_fs::sync_directory(root.path())
        })();
        if result.is_err() {
            let _ = root.remove_child(&stage);
        }
        result?;
    }
    let (mut file, state) = root.open_read(TOKEN_FILE).map_err(io::Error::other)?;
    if state.links != 1
        || state.size != 64
        || !private_fs::is_owner_private(&root.path().join(TOKEN_FILE))?
    {
        return Err(invalid("Invalid owner credential file"));
    }
    let mut token = String::new();
    Read::by_ref(&mut file)
        .take(65)
        .read_to_string(&mut token)?;
    if token.len() != 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("Invalid owner credential file"));
    }
    Ok(token)
}

struct ControlApi {
    root: PathBuf,
    token: String,
    descriptor: ServiceDescriptor,
    stop: Arc<AtomicBool>,
    preserve_owned_jobs: Arc<AtomicBool>,
    owner_api: Option<Arc<owner::OwnerApi>>,
    frontend: Option<Arc<crate::frontend_assets::FrontendAssets>>,
    memory_sync: Option<Arc<crate::native_memory_sync_owner::OwnerMemorySyncApi>>,
    chat_startup_sha256: Option<local_ai_core::Sha256Digest>,
    memory_sync_startup_sha256: Option<local_ai_core::Sha256Digest>,
}

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub(crate) use owner::device_relocation::{DeviceRelocation, read_device_relocation};

impl ControlApi {
    fn public_asset_request(&self, method: &str, route: &str) -> bool {
        let path = route.split('?').next().unwrap_or(route);
        method == "GET"
            && self.frontend.is_some()
            && path != "/healthz"
            && path != "/api"
            && !path.starts_with("/api/")
    }

    fn dispatch(&self, method: &str, route: &str, body: &[u8]) -> (u16, Value) {
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        {
            let path=route.split('?').next().unwrap_or(route);
            if path == "/api/native/devices" {
                return self.owner_api.as_ref().map_or_else(
                    || (503, json!({"error":"Native owner metadata is not configured"})),
                    |owner| owner.devices_control(method, body));
            }
            if path == "/api/storage" {
                return self.owner_api.as_ref().map_or_else(
                    || (503, json!({"error":"Native owner metadata is not configured"})),
                    |owner| owner.storage_request(method, body));
            }
            if path == "/api/chats/delete" && method == "POST" {
                return self.owner_api.as_ref().map_or_else(
                    || (503, json!({"error":"Native owner metadata is not configured"})),
                    |owner| owner.storage_delete_chats(body));
            }
            if path=="/api/teams" {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.teams(method,body));
            }
            if path.starts_with("/api/team/") {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.team_detail(method,route));
            }
            #[cfg(windows)]
            if path == "/api/provider-keys" {
                return self.owner_api.as_ref().map_or_else(
                    || (503, json!({"error":"Local credential vault unavailable"})),
                    |owner| owner.provider_keys(method, body));
            }
            if matches!(path,"/api/connections"|"/api/agents"|"/api/connection-keys") {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.connection_control(method,route,body));
            }
            #[cfg(windows)]
            if path=="/api/wsl" {return self.owner_api.as_ref().map_or_else(||(503,json!({"error":"Local host unavailable"})),|owner|owner.wsl_control(method,body));}
            if matches!(path,"/api/hardware"|"/api/hardware/live"|"/api/information") {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.hardware_control(method,route));
            }
            if path == "/api/local-models" || path.starts_with("/api/local-models/") {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.local_models_control(method,route,body));
            }
            if path == "/api/pod" || path.starts_with("/api/pod/") {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.public_pod_control(method,route,body));
            }
            if matches!(path,"/api/chat-goal"|"/api/thinking-budget") {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|if path=="/api/chat-goal"{owner.chat_goal_control(method,body)}else{owner.thinking_budget_control(method,body)});
            }
            if matches!(path,"/api/settings"|"/api/takeover") {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.model_settings_control(method,route,body)
                        .unwrap_or((404,json!({"error":"Unknown native model selection route"}))));
            }
            if path=="/api/skills" || path.starts_with("/api/skill-drafts/")
                || (path.starts_with("/api/chat/") && (path.ends_with("/skills")||path.ends_with("/skill-drafts"))) {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.skills_control(method,route,body));
            }
            if path.starts_with("/api/chat/") && path.ends_with("/files") {
                return self.owner_api.as_ref().map_or_else(
                    ||(503,json!({"error":"Native owner metadata is not configured"})),
                    |owner|owner.generated_files_control(method,route));
            }
        }
        if route == "/api/attachment-chat" {
            return self.owner_api.as_ref().map_or_else(
                || (503,json!({"error":"Native owner metadata is not configured"})),
                |owner|owner.prepare_attachment_chat(method,body),
            );
        }
        if method=="DELETE" && owner::attachments::address(route).is_some() {
            return self.owner_api.as_ref().map_or_else(
                || (503,json!({"error":"Native owner metadata is not configured"})),
                |owner|owner.attachment_delete(route),
            );
        }
        if matches!(route, "/api/schedules" | "/api/schedules/action") {
            return self.owner_api.as_ref().map_or_else(
                || (503, json!({"error":"Native owner metadata is not configured"})),
                |owner| owner.schedule_control(method, route, body),
            );
        }
        if matches!(route.split('?').next(), Some("/api/library" | "/api/memory")) {
            return self.owner_api.as_ref().map_or_else(
                || (503, json!({"error":"Native owner metadata is not configured"})),
                |owner| owner.library_control(method, route, body),
            );
        }
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if matches!(route, "/api/messages" | "/api/prompt-queue" | "/api/stop" | "/api/pause" | "/api/resume") {
            return self.owner_api.as_ref().map_or_else(
                || (503,json!({"error":"Native desktop metadata is not configured"})),
                |owner| if owner.chat_ingress().is_some() {
                    owner.chat_control(method,route,body)
                } else {
                    owner.local_chat_bridge_control(method,route,body)
                },
            );
        }
        if route.starts_with("/api/chat/") {
            if let Some(owner) = self.owner_api.as_ref()
                && owner.chat_ingress().is_none()
                && let Some(reply) = owner.local_chat_bridge_read(method, route)
            {
                return reply;
            }
            #[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
            if let Some(reply)=self.owner_api.as_ref().and_then(|owner|owner.live_or_receipt(method,route)){return reply;}

            return self.owner_api.as_ref().map_or_else(
                || (503,json!({"error":"Native desktop metadata is not configured"})),
                |owner| owner.chat_read(method,route),
            );
        }
        if route == "/api/connector" {
            return self.owner_api.as_ref().map_or_else(
                || (503,json!({"error":"Native desktop metadata is not configured"})),
                |owner| owner.connector_snapshot(method),
            );
        }
        if let Some(suffix) = route
            .strip_prefix("/api/native/memory-sync")
            .filter(|suffix| matches!(*suffix, "" | "/apply"))
        {
            return self.memory_sync.as_ref().map_or_else(
                || {
                    (
                        503,
                        json!({"error":"Desktop memory synchronization is not configured"}),
                    )
                },
                |sync| {
                    sync.dispatch(
                        method,
                        suffix,
                        body,
                        jiff::Timestamp::now().as_millisecond(),
                    )
                },
            );
        }
        if route == "/api/native/activity" {
            return self.owner_api.as_ref().map_or_else(
                || {
                    (
                        503,
                        json!({"error":"Native owner metadata is not configured"}),
                    )
                },
                |owner| owner.activity(method, body),
            );
        }
        if route == "/api/native/client-state" {return self.owner_api.as_ref().map_or_else(||(503,json!({"error":"Native owner unavailable"})),|owner|owner.client_state(method,body));}
        if route == "/api/native/owner" {
            return self.owner_api.as_ref().map_or_else(
                || {
                    (
                        503,
                        json!({"error":"Native owner metadata is not configured"}),
                    )
                },
                |owner| owner.dispatch(method, body),
            );
        }
        if route == "/healthz" && method == "GET" {
            return (
                200,
                json!({"service": SERVICE, "instance_id": self.descriptor.instance_id,
                "protocol_version": 1, "platform_ready": false}),
            );
        }
        if route == "/api/native/status" && method == "GET" {
            // This endpoint cannot infer GPU activity from service liveness.
            // Attached chat runtimes expose their actual progress per chat.
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            let inference_started = if self.owner_api.as_ref().and_then(|api| api.chat_ingress()).is_some() {
                Value::Null
            } else { json!(false) };
            #[cfg(not(any(windows, all(target_os = "linux", feature = "native-attached-inference"))))]
            let inference_started = json!(false);
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            let maintenance_chats = self.owner_api.as_ref()
                .and_then(|api| api.chat_ingress())
                .map(|ingress| ingress.coordinator.maintenance_chat_ids());
            #[cfg(not(any(windows, all(target_os = "linux", feature = "native-attached-inference"))))]
            let maintenance_chats: Option<Vec<String>> = None;
            return (
                200,
                json!({"service":self.descriptor, "execution_os":std::env::consts::OS,
                "platform_ready":false, "qualification":"migration_candidate",
                "control_routes":["agents","connections","teams","schedules"],
                "owner_metadata_available":self.owner_api.is_some(),
                "memory_sync_available":self.memory_sync.is_some(),
                "client_state_available":self.owner_api.is_some(),
                "frontend_asset_count":self.frontend.as_ref().map_or(0, |frontend| frontend.inventory_len()),
                "bindings":{
                    "service_state_root":self.root,
                    "platform_state_root":self.owner_api.as_ref().map(|api| api.binding()["platform_state_root"].clone()),
                    "execution_host_id":self.owner_api.as_ref().map(|api| api.binding()["execution_host_id"].clone()),
                    "chat_startup_sha256":self.chat_startup_sha256,
                    "memory_sync_startup_sha256":self.memory_sync_startup_sha256,
                    "assets_root":self.frontend.as_ref().map(|frontend| frontend.root_path()),
                },
                "exiting":self.stop.load(Ordering::Acquire),
                "maintenance_chats":maintenance_chats,
                "inference_started":inference_started, "inference_status_route":"/api/chat/CHAT_ID",
                "installed_runtime_replaced":false}),
            );
        }
        if route == "/api/native/exit" && method == "POST" {
            let update=match serde_json::from_slice::<Value>(body).ok() {
                Some(Value::Object(value)) if value.is_empty()=>false,
                Some(Value::Object(value)) if value.len()==1 && value.get("mode").and_then(Value::as_str)==Some("update")=>true,
                _=>return (422,json!({"error":"Exit requires {} or maintenance mode update"})),
            };
            let retained = (|| -> io::Result<()> {
                let root = Root::open(&self.root).map_err(io::Error::other)?;
                publish_private_record(
                    &root,
                    EXIT_FILE,
                    &ServiceExitRecord {
                        service: SERVICE.into(),
                        protocol_version: 1,
                        instance_id: self.descriptor.instance_id.clone(),
                        requested_at_ms: jiff::Timestamp::now().as_millisecond(),
                    },
                )
            })();
            if retained.is_err() {
                return (503, json!({"error":"Explicit exit could not be retained"}));
            }
            self.preserve_owned_jobs.store(update,Ordering::Release);
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            if let Some(ingress) = self.owner_api.as_ref().and_then(|api| api.chat_ingress()) {
                ingress.coordinator.shutdown();
            }
            self.stop.store(true, Ordering::Release);
            return (200, json!({"exiting":true}));
        }
        // These internal routes preserve the existing Rust request contracts.
        // Frontend snapshot/lifecycle adapters remain separate pending assembly;
        // they must never be represented by empty/successful placeholder data.
        let state_route = match route {
            "/api/native/agents" => "agents",
            "/api/native/connections" => "connections",
            "/api/native/teams" => "teams",
            "/api/native/schedules" => "schedules",
            _ => {
                return (
                    503,
                    json!({"error":"Desktop route is not assembled in this migration candidate"}),
                );
            }
        };
        let request = if method == "GET" {
            b"{\"action\":\"list\"}".as_slice()
        } else {
            body
        };
        let result = match state_route {
            "schedules" => crate::schedules::execute(
                &self.root.join("schedules"),
                request,
                jiff::Timestamp::now(),
                &[],
            ),
            "agents" => crate::agents::execute(&self.root.join("agents"), request),
            "connections" => crate::connectors::execute(&self.root.join("connectors"), request),
            "teams" => {
                let team_result=match &self.owner_api {
                    Some(owner)=>owner.native_team_control(request),
                    None=>crate::teams::execute(&self.root.join("teams").join("teams.sqlite3"),request),
                };
                match team_result {
                    Ok(value)=>Ok(value),
                    Err(error)=>{
                        // Safe typed diagnostics only: never echo request text,
                        // credentials, paths, or database statement contents.
                        let stage=error.downcast_ref::<crate::teams::StorageError>();
                        let sqlite=stage.map(|stage|&stage.source).or_else(||error.downcast_ref::<rusqlite::Error>());
                        let code=if let Some(rusqlite::Error::SqliteFailure(code,_))=sqlite {
                            format!("sqlite_{}",code.extended_code)
                        }else if let Some(error)=error.downcast_ref::<io::Error>() {
                            format!("io_{:?}_{}",error.kind(),error.raw_os_error().unwrap_or(0))
                        }else{"invalid_state".into()};
                        return (422,json!({"error":"Native state request rejected","error_code":code,"error_phase":stage.map(|stage|stage.phase)}));
                    }
                }
            }
            _ => unreachable!(),
        };
        match result {
            Ok(value) => (200, value),
            // Do not echo caller values/credentials from schema or DB errors.
            Err(_) => (422, json!({"error":"Native state request rejected"})),
        }
    }
}
