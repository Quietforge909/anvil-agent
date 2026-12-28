//! Application-owned native worker launch coordination, never tool execution.
//! Slow configuration I/O is outside the global map and per-chat launch locks.
use crate::{
    native_activity::NativeActivityStore,
    native_chat_dispatch::{NativeChatDispatcher, ThreadState, WorkerBinding, WorkerSnapshot},
    native_chat_session::NativeFirstOwnerMessage,
    native_chat_worker::{
        NativeChatWorkerConfig, NativeChatWorkerHandle, NativeWorkerStatus,
        start_native_chat_worker,
    },
    native_runtime_profile::{NativeSelectedProfile, NativeSupportingEvidence},
    owner_ui_registry::{ChatRecord, RecordState},
};
use local_ai_core::{ConversationId, Sha256Digest};
use local_ai_host::{filesystem::Root, private_fs};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
/// All values originate in retained, authenticated owner metadata/acceptance.
/// A factory resolves the same complete profiles/resources as desktop startup.
#[derive(Clone)]
pub struct NativeChatWorkerStartRequest {
    pub chat: ChatRecord,
    pub first_message: Option<NativeFirstOwnerMessage>,
    pub initial_request_id: Option<String>,
    pub queue_database: PathBuf,
}
/// Exact registered assignment supplied by the trusted startup factory.
/// No mailbox, Core work, independent job or model generation is reassigned.
pub struct NativeOwnerAssignment {
    pub(crate) previous: ChatRecord,
    pub(crate) previous_execution: ChatRecord,
    pub(crate) next_execution: ChatRecord,
    pub(crate) authority: crate::native_agent_authority::NativeAgentAuthority,
    pub(crate) epoch:u64,
}
/// Trusted startup configuration only. This must not execute model/tool steps;
/// the production NativeChatWorker remains the sole execution path.
pub trait NativeChatWorkerFactory: Send + Sync {
    fn model_catalog_metadata(&self)->io::Result<Vec<crate::native_chat_startup::NativeModelChoice>>{Ok(Vec::new())}
    fn model_defaults_metadata(&self)->io::Result<Option<crate::native_chat_startup::NativeModelDefaults>>{Ok(None)}
    /// Saved display metadata only. Never infer a default or verify executables.
    fn retained_chat_model_selection(&self,_chat:&ChatRecord)->io::Result<Option<crate::native_chat_startup::NativeChatModelSelection>>{Ok(None)}
    /// Selected Enable retains the same deep admission checks as execution.
    fn verify_registered_slot(&self,_id:&str,_hash:Sha256Digest)->io::Result<()> {Err(io::Error::new(io::ErrorKind::Unsupported,"Selected profile verification is unavailable"))}
    fn verify_runtime_recipe_binding(&self, _agent_id: &str, _original: Sha256Digest, _derived: &NativeSupportingEvidence) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "This factory cannot preflight runtime generation refresh"))
    }
    fn bind_owner_registry(&self, _path: &Path) -> io::Result<()> { Ok(()) }
    fn admit_qualification_variant(&self,_variant:&crate::native_chat_startup::NativeModelVariant,_proof:&NativeSupportingEvidence)->io::Result<Sha256Digest>{Err(io::Error::new(io::ErrorKind::Unsupported,"This factory cannot admit a fully qualified native model variant"))}
    fn publish_owner_variant(&self,_variant:&crate::native_chat_startup::NativeModelVariant)->io::Result<Sha256Digest>{Err(io::Error::new(io::ErrorKind::Unsupported,"Owner profile publication is unavailable"))}
    fn owner_service_variants(&self,_current_only:bool)->io::Result<Vec<crate::native_chat_startup::NativeModelVariant>>{Ok(Vec::new())}
    fn install_qualification_selection(&self,_chat:&ChatRecord,_source_agent_id:&str,_variant:&crate::native_chat_startup::NativeModelVariant)->io::Result<crate::native_chat_startup::NativeChatModelSelection>{Err(io::Error::new(io::ErrorKind::Unsupported,"This factory cannot install a full-platform qualification selection"))}
    fn model_variant(&self,_id:Sha256Digest)->io::Result<crate::native_chat_startup::NativeModelVariant>{Err(io::Error::new(io::ErrorKind::Unsupported,"This factory has no trusted full model variant"))}
    fn logical_agents(&self)->io::Result<Vec<crate::native_chat_startup::NativeChatStartupAgent>> {Err(io::Error::new(io::ErrorKind::Unsupported,"This factory has no trusted logical roster"))}
    fn model_catalog(&self)->io::Result<Vec<crate::native_chat_startup::NativeModelChoice>> {Err(io::Error::new(io::ErrorKind::Unsupported,"This factory has no trusted model catalog"))}
    fn model_defaults(&self)->io::Result<Option<crate::native_chat_startup::NativeModelDefaults>> {Err(io::Error::new(io::ErrorKind::Unsupported,"This factory has no trusted model defaults"))}
    fn save_model_defaults(&self,_expected:u64,_logical:&str,_id:Sha256Digest)->io::Result<crate::native_chat_startup::NativeModelDefaults>{Err(io::Error::new(io::ErrorKind::Unsupported,"This factory cannot select model defaults"))}
    fn chat_model_selection(&self,_chat:&ChatRecord)->io::Result<crate::native_chat_startup::NativeChatModelSelection>{Err(io::Error::new(io::ErrorKind::Unsupported,"This factory cannot resolve pinned chat models"))}
    fn select_chat_model(&self,_chat:&ChatRecord,_id:Sha256Digest,_request:&str)->io::Result<crate::native_chat_startup::NativeChatModelSelection>{Err(io::Error::new(io::ErrorKind::Unsupported,"This factory cannot prepare a model takeover"))}
    fn prepare_chat_model_takeover(&self,chat:&ChatRecord,id:Sha256Digest,request:&str)->io::Result<crate::native_chat_startup::NativeModelTakeoverPreparation> {
        Ok(crate::native_chat_startup::NativeModelTakeoverPreparation{before:Some(self.chat_model_selection(chat)?),after:self.select_chat_model(chat,id,request)?,imported_origin:None})
    }
    /// Restore an exact previous pointer after a failed owner transaction; this
    /// is metadata rollback, never permission to run the previous model.
    fn rollback_chat_model_selection(&self,chat:&ChatRecord,expected:Sha256Digest,before:Option<&crate::native_chat_startup::NativeChatModelSelection>)->io::Result<()> {
        if let Some(before)=before {self.commit_chat_model(chat,Some(expected),before)}
        else {self.remove_chat_model_selection_if_current(chat,expected)}
    }
    fn remove_chat_model_selection_if_current(&self,_chat:&ChatRecord,_expected:Sha256Digest)->io::Result<()> {Err(io::Error::new(io::ErrorKind::Unsupported,"Exact model-selection rollback is unavailable"))}
    fn commit_chat_model(&self,_chat:&ChatRecord,_expected:Option<Sha256Digest>,_selection:&crate::native_chat_startup::NativeChatModelSelection)->io::Result<()>{Err(io::Error::new(io::ErrorKind::Unsupported,"This factory cannot commit a model takeover"))}

    fn install_runtime_recipe(
        &self,
        _agent_id: &str,
        _original: Sha256Digest,
        _derived: &NativeSupportingEvidence,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "This native factory does not support verified runtime rebinding",
        ))
    }
    fn effective_runtime_recipe(
        &self,
        _agent_id: &str,
        _original: Sha256Digest,
    ) -> io::Result<Option<NativeSupportingEvidence>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "This native factory does not support verified runtime rebinding",
        ))
    }
    fn remove_runtime_recipe_if_current(
        &self,
        _agent_id: &str,
        _original: Sha256Digest,
        _derived: &NativeSupportingEvidence,
    ) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "This native factory does not support verified runtime rebinding",
        ))
    }
    /// Explicit authenticated owner start only. Not called by reads, model
    /// actions, factory selection or the ordinary worker execution loop.
    fn prepare_owner_start(
        &self,
        _request: &NativeChatWorkerStartRequest,
        _allow_new_solo: bool,
    ) -> io::Result<()> {
        Ok(())
    }
    fn owner_execution_slot(&self,_request:&NativeChatWorkerStartRequest)->io::Result<Option<String>> {Ok(None)}
    fn previous_owner_assignment(&self,_request:&NativeChatWorkerStartRequest)->io::Result<Option<NativeOwnerAssignment>> {Ok(None)}
    fn verify_previous_model_settled(&self,_assignment:&NativeOwnerAssignment)->io::Result<()> {
        Err(io::Error::other("Previous model state requires reconciliation"))
    }
    fn prepare(&self, request: &NativeChatWorkerStartRequest)
    -> io::Result<NativeChatWorkerConfig>;
}
impl<F> NativeChatWorkerFactory for F
where
    F: Fn(&NativeChatWorkerStartRequest) -> io::Result<NativeChatWorkerConfig> + Send + Sync,
{
    fn prepare(
        &self,
        request: &NativeChatWorkerStartRequest,
    ) -> io::Result<NativeChatWorkerConfig> {
        self(request)
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct NativeChatWorkerSelection {
    pub model: Option<crate::owner_ui_registry::ModelProfileReference>,
    pub selected_profile: NativeSelectedProfile,
    pub behavior_profile: NativeSelectedProfile,
    pub runtime_manifest_sha256: Sha256Digest,
    pub inference_recipe_sha256: Sha256Digest,
    pub owner_access: crate::owner_ui_registry::OwnerAccessMode,
}
#[derive(Clone, Debug, Serialize)]
pub struct NativeChatCoordinatorSnapshot {
    pub binding: WorkerBinding,
    pub preparing: bool,
    pub stop_requested: bool,
    pub retired: bool,
    pub minimum_selection_revision: u64,
    pub worker: Option<NativeWorkerStatus>,
    pub thread: Option<WorkerSnapshot>,
    pub selection: Option<NativeChatWorkerSelection>,
    pub last_start_error: Option<String>,
    pub startup_reason: Option<NativeStartupReason>,
}
#[derive(Clone, Debug, Serialize)]
pub struct NativeStartupReason {pub code:&'static str,pub message:&'static str,pub retryable:bool}
#[derive(Debug)]
struct NativeAgentBusy;
impl std::fmt::Display for NativeAgentBusy {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str("Selected agent is working or yielding at an idle boundary; this prompt remains queued")}}
impl std::error::Error for NativeAgentBusy {}
fn agent_busy()->io::Error {io::Error::new(io::ErrorKind::WouldBlock,NativeAgentBusy)}
pub(crate) fn is_agent_busy(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|error| error.is::<NativeAgentBusy>())
}
fn startup_reason(error:&io::Error)->NativeStartupReason {
    if is_agent_busy(error) {
        NativeStartupReason {code:"agent_busy",message:"The selected agent is finishing its current work; this prompt remains queued.",retryable:true}
    } else {
        NativeStartupReason {code:"startup_reconciliation_required",message:"The saved worker could not start safely. Its prompts and work are preserved for recovery.",retryable:false}
    }
}
/// An explicit owner launch reservation. Its opaque generation prevents a
/// deferred pre-stop launch from overriding a later owner stop.
#[derive(Clone, Debug)]
pub struct NativeChatLaunchReservation {
    binding: WorkerBinding,
    generation: u64,
    require_current_generation: bool,
}
/// Trusted comparison handoff fence. It reuses the existing launch generation;
/// an instance identity prevents a saved pause from authorizing a new backend.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub(crate) struct NativeChatControlToken {
    instance_id: uuid::Uuid,
    generation: u64,
}
impl NativeChatControlToken {
    pub(crate) fn precedes_stop(&self, cutoff:&Self)->bool {
        self.instance_id!=cutoff.instance_id || self.generation<cutoff.generation
    }
}
struct SlotState {
    preparing: bool,
    stop_requested: bool,
    retired: bool,
    minimum_selection_revision: u64,
    execution_slot: Option<String>,
    owner_prepared: Option<u64>,
    latest_reservation: u64,
    cancelled_through: u64,
    handle: Option<NativeChatWorkerHandle>,
    selection: Option<NativeChatWorkerSelection>,
    last_start_error: Option<String>,
    last_start_reason: Option<NativeStartupReason>,
}
struct Slot {
    binding: WorkerBinding,
    state: Mutex<SlotState>,
    changed: Condvar,
}
#[derive(Default)]
struct Slots {
    by_conversation: BTreeMap<ConversationId, Arc<Slot>>,
    by_chat: BTreeMap<String, ConversationId>,
}
/// One backend instance owns both dispatcher and actual handles. Keeping the
/// handle map here prevents duplicate browser clients from losing worker state.
pub struct NativeChatCoordinator {
    instance_id: uuid::Uuid,
    host_id: String,
    desktop_state_root: PathBuf,
    factory: Arc<dyn NativeChatWorkerFactory>,
    dispatcher: NativeChatDispatcher,
    slots: Mutex<Slots>,
    closing: AtomicBool,
    owner_starts: Mutex<()>,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn mismatch() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Native chat host/agent/conversation binding changed",
    )
}
fn closing() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "Native desktop is shutting down; no new worker was launched",
    )
}
fn terminal(state: ThreadState) -> bool {
    matches!(
        state,
        ThreadState::Returned | ThreadState::ReportedFailure | ThreadState::Panicked
    )
}
fn binding(chat: &ChatRecord) -> WorkerBinding {
    WorkerBinding {
        host_id: chat.host_id.clone(),
        agent_id: chat.agent_id.clone(),
        chat_id: chat.id.clone(),
        conversation_id: chat.conversation_id,
    }
}
impl NativeChatCoordinator {
    pub(crate) fn model_catalog_metadata(&self)->io::Result<Vec<crate::native_chat_startup::NativeModelChoice>>{self.factory.model_catalog_metadata()}
    pub(crate) fn model_defaults_metadata(&self)->io::Result<Option<crate::native_chat_startup::NativeModelDefaults>>{self.factory.model_defaults_metadata()}
    pub(crate) fn retained_chat_model_selection(&self,chat:&ChatRecord)->io::Result<Option<crate::native_chat_startup::NativeChatModelSelection>>{self.factory.retained_chat_model_selection(chat)}
    pub(crate) fn verify_registered_slot(&self,id:&str,hash:Sha256Digest)->io::Result<()>{self.factory.verify_registered_slot(id,hash)}
    pub(crate) fn admit_qualification_variant(&self,variant:&crate::native_chat_startup::NativeModelVariant,proof:&NativeSupportingEvidence)->io::Result<Sha256Digest>{self.factory.admit_qualification_variant(variant,proof)}
    pub(crate) fn publish_owner_variant(&self,variant:&crate::native_chat_startup::NativeModelVariant)->io::Result<Sha256Digest>{self.factory.publish_owner_variant(variant)}
    pub(crate) fn owner_service_variants(&self,current_only:bool)->io::Result<Vec<crate::native_chat_startup::NativeModelVariant>>{self.factory.owner_service_variants(current_only)}
    pub fn model_variant(&self,id:Sha256Digest)->io::Result<crate::native_chat_startup::NativeModelVariant>{self.factory.model_variant(id)}
    pub(crate) fn install_qualification_selection(&self,chat:&ChatRecord,source_agent:&str,variant:&crate::native_chat_startup::NativeModelVariant)->io::Result<crate::native_chat_startup::NativeChatModelSelection>{
        self.with_inactive_factory_control(chat,|factory|factory.install_qualification_selection(chat,source_agent,variant))?
    }
    pub fn logical_agents(&self)->io::Result<Vec<crate::native_chat_startup::NativeChatStartupAgent>> {self.factory.logical_agents()}
    pub fn model_catalog(&self)->io::Result<Vec<crate::native_chat_startup::NativeModelChoice>> {self.factory.model_catalog()}
    pub fn model_defaults(&self)->io::Result<Option<crate::native_chat_startup::NativeModelDefaults>> {self.factory.model_defaults()}
    pub fn save_model_defaults(&self,expected:u64,logical:&str,id:Sha256Digest)->io::Result<crate::native_chat_startup::NativeModelDefaults>{self.factory.save_model_defaults(expected,logical,id)}
    pub fn chat_model_selection(&self,chat:&ChatRecord)->io::Result<crate::native_chat_startup::NativeChatModelSelection>{self.factory.chat_model_selection(chat)}
    pub fn select_chat_model(&self,chat:&ChatRecord,id:Sha256Digest,request:&str)->io::Result<crate::native_chat_startup::NativeChatModelSelection>{self.factory.select_chat_model(chat,id,request)}
    pub fn commit_chat_model(&self,chat:&ChatRecord,expected:Option<Sha256Digest>,selection:&crate::native_chat_startup::NativeChatModelSelection)->io::Result<()>{self.factory.commit_chat_model(chat,expected,selection)}

    pub fn new(
        host_id: String,
        desktop_state_root: PathBuf,
        factory: Arc<dyn NativeChatWorkerFactory>,
    ) -> io::Result<Self> {
        let dispatcher = NativeChatDispatcher::new(&host_id)?;
        let root = Root::open(&desktop_state_root)?;
        if !private_fs::is_owner_private(root.path())? {
            return Err(invalid(
                "Native chat coordinator needs the existing private desktop state root",
            ));
        }
        Ok(Self {
            instance_id: uuid::Uuid::now_v7(),
            host_id,
            desktop_state_root: root.path().to_path_buf(),
            factory,
            dispatcher,
            slots: Mutex::new(Slots::default()),
            closing: AtomicBool::new(false),
            owner_starts: Mutex::new(()),
        })
    }
    pub fn host_id(&self) -> &str {
        &self.host_id
    }
    pub fn desktop_state_root(&self) -> &Path {
        &self.desktop_state_root
    }
    /// Trusted lifecycle host only: caller holds owner ingress and verifies
    /// the complete engine group is idle before changing its generation.
    pub fn install_runtime_recipe(
        &self,
        agent_id: &str,
        original: Sha256Digest,
        derived: &NativeSupportingEvidence,
    ) -> io::Result<()> {
        self.factory
            .install_runtime_recipe(agent_id, original, derived)
    }
    pub fn verify_runtime_recipe_binding(&self, agent_id: &str, original: Sha256Digest, derived: &NativeSupportingEvidence) -> io::Result<()> {
        self.factory.verify_runtime_recipe_binding(agent_id, original, derived)
    }
    pub fn effective_runtime_recipe(
        &self,
        agent_id: &str,
        original: Sha256Digest,
    ) -> io::Result<Option<NativeSupportingEvidence>> {
        self.factory.effective_runtime_recipe(agent_id, original)
    }
    pub fn remove_runtime_recipe_if_current(
        &self,
        agent_id: &str,
        original: Sha256Digest,
        derived: &NativeSupportingEvidence,
    ) -> io::Result<bool> {
        self.factory
            .remove_runtime_recipe_if_current(agent_id, original, derived)
    }
    pub fn bind_owner_registry(&self, path: &Path) -> io::Result<()> {
        self.factory.bind_owner_registry(path)
    }
    fn validate(&self, chat: &ChatRecord, launch: bool) -> io::Result<WorkerBinding> {
        if chat.host_id != self.host_id
            || chat.id.is_empty()
            || chat.id.len() > 128
            || !chat.conversation_id.is_v7()
            || chat.agent_id.is_empty()
            || chat.agent_id.len() > 8
            || chat.agent_id.chars().any(char::is_control)
            || chat.id.chars().any(char::is_control)
        {
            return Err(mismatch());
        }
        if launch && chat.state != RecordState::Active {
            return Err(invalid(
                "Restore this saved chat before explicitly starting its worker",
            ));
        }
        Ok(binding(chat))
    }
    fn slot(&self, chat: &ChatRecord, create: bool, launch: bool) -> io::Result<Option<Arc<Slot>>> {
        let binding = self.validate(chat, launch)?;
        let mut map = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map
            .by_chat
            .get(&chat.id)
            .is_some_and(|id| *id != chat.conversation_id)
        {
            return Err(mismatch());
        }
        if let Some(slot) = map.by_conversation.get(&chat.conversation_id) {
            if slot.binding != binding {
                return Err(mismatch());
            }
            return Ok(Some(slot.clone()));
        }
        if !create {
            return Ok(None);
        }
        let slot = Arc::new(Slot {
            binding,
            state: Mutex::new(SlotState {
                preparing: false,
                stop_requested: false,
                retired: false,
                minimum_selection_revision: 0,
                execution_slot: None,
                owner_prepared: None,
                latest_reservation: 0,
                cancelled_through: 0,
                handle: None,
                selection: None,
                last_start_error: None,
                last_start_reason: None,
            }),
            changed: Condvar::new(),
        });
        map.by_chat.insert(chat.id.clone(), chat.conversation_id);
        map.by_conversation
            .insert(chat.conversation_id, slot.clone());
        Ok(Some(slot))
    }
    pub fn reserve_start(&self, chat: &ChatRecord) -> io::Result<NativeChatLaunchReservation> {
        self.reserve_start_guarded(chat, None)
    }
    pub(crate) fn control_token(
        &self,
        chat: &ChatRecord,
    ) -> io::Result<Option<NativeChatControlToken>> {
        let Some(slot) = self.slot(chat, false, false)? else {
            return Ok(None);
        };
        let state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(Some(NativeChatControlToken {
            instance_id: self.instance_id,
            generation: state.latest_reservation,
        }))
    }
    /// Cancellation watermark ignores ordinary inbox wakes. Deferred owner
    /// settings can honor queued messages while a later Stop or backend change
    /// still invalidates their automatic continuation authority.
    pub(crate) fn stop_control_token(&self,chat:&ChatRecord)->io::Result<Option<NativeChatControlToken>>{
        let Some(slot)=self.slot(chat,false,false)? else{return Ok(None);};
        let state=slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(Some(NativeChatControlToken{instance_id:self.instance_id,generation:state.cancelled_through}))
    }
    pub(crate) fn reserved_stop_control_token(&self,chat:&ChatRecord,reservation:&NativeChatLaunchReservation)->io::Result<NativeChatControlToken> {
        let slot=self.slot(chat,false,false)?.ok_or_else(mismatch)?;
        let state=slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::validate_reservation(&state,reservation,chat)?;
        Ok(NativeChatControlToken{instance_id:self.instance_id,generation:state.cancelled_through})
    }
    pub(crate) fn reserve_start_if_stop_unchanged(&self,chat:&ChatRecord,token:&NativeChatControlToken)->io::Result<NativeChatLaunchReservation> {
        if self.closing.load(Ordering::Acquire) {return Err(closing());}
        let slot=self.slot(chat,true,true)?.expect("create supplied");
        let mut state=slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::validate_selection(&state,chat)?;
        if token.instance_id!=self.instance_id || token.generation!=state.cancelled_through {
            return Err(io::Error::new(io::ErrorKind::Interrupted,"Owner Stop or backend change cancelled this deferred launch"));
        }
        Self::advance_control(&mut state)?;
        Ok(NativeChatLaunchReservation{binding:slot.binding.clone(),generation:state.latest_reservation,require_current_generation:false})
    }
    /// Owner-side evidence work may begin before a chat ever had a worker.
    /// Capture an unstarted scope so a later Stop is still distinguishable.
    pub(crate) fn capture_control_token(
        &self,
        chat: &ChatRecord,
    ) -> io::Result<NativeChatControlToken> {
        let slot = self.slot(chat, true, false)?.expect("create supplied");
        let state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(NativeChatControlToken {
            instance_id: self.instance_id,
            generation: state.latest_reservation,
        })
    }
    pub(crate) fn reserve_start_if_unchanged(
        &self,
        chat: &ChatRecord,
        token: &NativeChatControlToken,
    ) -> io::Result<NativeChatLaunchReservation> {
        self.reserve_start_guarded(chat, Some(token))
    }
    /// Short trusted metadata/Core edit at an inactive boundary. The caller
    /// holds owner ingress; the operation must not call the coordinator.
    pub(crate) fn with_inactive_control<T>(&self,chat:&ChatRecord,operation:impl FnOnce()->T)->io::Result<T> {
        self.with_inactive_factory_control(chat,|_|operation())
    }
    pub(crate) fn with_inactive_factory_control<T>(&self,chat:&ChatRecord,operation:impl FnOnce(&dyn NativeChatWorkerFactory)->T)->io::Result<T> {
        if self.closing.load(Ordering::Acquire) {
            return Err(closing());
        }
        if chat.state == RecordState::Deleted {
            return Err(invalid("Deleted chat controls are unavailable"));
        }
        let slot = self.slot(chat, true, false)?.expect("create supplied");
        let mut state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::validate_selection(&state, chat)?;
        if state.preparing
            || state.handle.as_ref().is_some_and(|handle| {
                matches!(
                    handle.control.snapshot().thread_state,
                    ThreadState::Starting | ThreadState::Running
                )
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Pause the active worker before editing its retained goal",
            ));
        }
        // Supersede comparison auto-resume tokens without sending Stop or
        // cancelling an ordinary launch that will read the newly edited Core.
        Self::advance_control(&mut state)?;
        let value = operation(self.factory.as_ref());
        drop(state);
        slot.changed.notify_all();
        Ok(value)
    }
    fn advance_control(state: &mut SlotState) -> io::Result<()> {
        state.latest_reservation = state
            .latest_reservation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Native launch reservation generation exhausted"))?;
        Ok(())
    }
    fn reserve_start_guarded(
        &self,
        chat: &ChatRecord,
        expected: Option<&NativeChatControlToken>,
    ) -> io::Result<NativeChatLaunchReservation> {
        if self.closing.load(Ordering::Acquire) {
            return Err(closing());
        }
        let slot = self.slot(chat, true, true)?.expect("create supplied");
        let mut state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::validate_selection(&state, chat)?;
        if expected.is_some_and(|token| {
            token.instance_id != self.instance_id || token.generation != state.latest_reservation
        }) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Owner controls or native backend changed after the comparison pause",
            ));
        }
        Self::advance_control(&mut state)?;
        Ok(NativeChatLaunchReservation {
            binding: slot.binding.clone(),
            generation: state.latest_reservation,
            require_current_generation: expected.is_some(),
        })
    }
    fn validate_reservation(
        state: &SlotState,
        ticket: &NativeChatLaunchReservation,
        chat: &ChatRecord,
    ) -> io::Result<()> {
        Self::validate_selection(state, chat)?;
        if ticket.binding != binding(chat)
            || ticket.generation == 0
            || ticket.generation > state.latest_reservation
            || ticket.require_current_generation && ticket.generation != state.latest_reservation
        {
            return Err(mismatch());
        }
        if ticket.generation <= state.cancelled_through {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Owner cancelled this reserved worker launch",
            ));
        }
        Ok(())
    }
    /// Runs owner-only preparation outside all launch/map locks. Enrollment is
    /// durable metadata, not admission; the same reservation is rechecked after
    /// its I/O and again by start_reserved before worker registration.
    pub fn prepare_owner_start(
        &self,
        reservation: &NativeChatLaunchReservation,
        request: &NativeChatWorkerStartRequest,
        allow_new_solo: bool,
    ) -> io::Result<()> {
        let _owner=self.owner_starts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = self
            .slot(&request.chat, false, false)?
            .ok_or_else(mismatch)?;
        {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let result = (|| {
                if self.closing.load(Ordering::Acquire) {
                    return Err(closing());
                }
                self.validate(&request.chat, true)?;
                Self::validate_reservation(&state, reservation, &request.chat)?;
                if !request.queue_database.is_absolute() {
                    return Err(invalid("Use the retained absolute owner queue database"));
                }
                Ok(())
            })();
            if let Err(error) = result {
                state.last_start_reason=Some(startup_reason(&error));
                state.last_start_error = Some(error.to_string().chars().take(2048).collect());
                return Err(error);
            }
        }
        let execution=match self.factory.owner_execution_slot(request) {
            Ok(execution)=>execution,
            Err(error)=>{let mut state=slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);state.last_start_error=Some(error.to_string().chars().take(2048).collect());state.last_start_reason=Some(startup_reason(&error));return Err(error);}
        };
        let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(execution)=&execution {
                let other=self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner).by_conversation.values().filter(|s|s.binding.chat_id!=request.chat.id).cloned().collect::<Vec<_>>();
                for other in other {
                    Self::settle_owner_handoff(&other, |state| {
                        state.execution_slot.as_ref()==Some(execution) || state.handle.as_ref().is_some_and(|h|h.snapshot().agent_lease.as_ref().is_some_and(|lease|&lease.agent_id==execution))
                    })?;
                }
            }
            if let Some(assignment)=self.factory.previous_owner_assignment(request)? {
                let previous=self.slot(&assignment.previous,false,false)?;
                if let Some(previous)=previous {
                    Self::settle_owner_handoff(&previous, |_| true)?;
                }
                self.factory.verify_previous_model_settled(&assignment)?;
                assignment.authority.reassign_settled(&assignment.previous_execution,&assignment.next_execution,assignment.epoch).map_err(io::Error::other)?;
            }
            self.factory.prepare_owner_start(request, allow_new_solo)
        }))
        .unwrap_or_else(|_| {
            Err(io::Error::other(
                "Owner start preparation unwound; retained work was not replaced",
            ))
        });
        let mut state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = if self.closing.load(Ordering::Acquire) {
            Err(closing())
        } else {
            Self::validate_reservation(&state, reservation, &request.chat).and(prepared)
        };
        if result.is_ok() {state.owner_prepared=Some(reservation.generation);state.execution_slot=execution;}
        state.last_start_reason=result.as_ref().err().map(startup_reason);
        if let Err(error)=&result {eprintln!("Native owner preparation failed: {error}");}
        state.last_start_error = result
            .as_ref()
            .err()
            .map(|error| error.to_string().chars().take(2048).collect());
        result
    }

    fn settle_owner_handoff(slot: &Slot, matches_slot: impl Fn(&SlotState) -> bool) -> io::Result<()> {
        let idle_worker = {
            let state = slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            Self::owner_handoff_worker(&state, &matches_slot)?
        };
        let Some(handle) = idle_worker else { return Ok(()) };
        handle.request_idle_yield();
        if !handle.control.wait_for_return(std::time::Duration::from_secs(1)) {
            return Err(agent_busy());
        }
        let state = slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if Self::owner_handoff_worker(&state, &matches_slot)?.is_some() {
            return Err(agent_busy());
        }
        Ok(())
    }

    fn owner_handoff_worker(state: &SlotState, matches_slot: impl Fn(&SlotState) -> bool) -> io::Result<Option<NativeChatWorkerHandle>> {
        use crate::native_chat_worker::NativeWorkerPhase;
        if !matches_slot(state) { return Ok(None) }
        if state.preparing || state.owner_prepared.is_some_and(|generation| generation > state.cancelled_through) {
            return Err(agent_busy());
        }
        let Some(handle) = state.handle.as_ref().filter(|handle| !terminal(handle.control.snapshot().thread_state)) else {
            return Ok(None);
        };
        match handle.snapshot().phase {
            NativeWorkerPhase::WaitingOwner | NativeWorkerPhase::WaitingGoal | NativeWorkerPhase::GoalTerminal => Ok(Some(handle.clone())),
            _ => Err(agent_busy()),
        }
    }
    /// Explicit authenticated send/resume only. Reads never call this method.
    /// A live thread is returned unchanged; only a terminal thread is restarted.
    pub fn start(
        &self,
        chat: &ChatRecord,
        first_message: Option<NativeFirstOwnerMessage>,
        initial_request_id: Option<String>,
        queue_database: PathBuf,
    ) -> io::Result<NativeChatWorkerHandle> {
        let reservation = self.reserve_start(chat)?;
        self.start_reserved(
            reservation,
            chat,
            first_message,
            initial_request_id,
            queue_database,
        )
    }
    pub fn start_reserved(
        &self,
        reservation: NativeChatLaunchReservation,
        chat: &ChatRecord,
        first_message: Option<NativeFirstOwnerMessage>,
        initial_request_id: Option<String>,
        queue_database: PathBuf,
    ) -> io::Result<NativeChatWorkerHandle> {
        let _owner=self.owner_starts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closing.load(Ordering::Acquire) {
            return Err(closing());
        }
        if !queue_database.is_absolute() {
            return Err(invalid("Use the retained absolute owner queue database"));
        }
        let slot = self.slot(chat, true, true)?.expect("create supplied");
        {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while state.preparing {
                Self::validate_reservation(&state, &reservation, chat)?;
                if self.closing.load(Ordering::Acquire) {
                    return Err(closing());
                }
                state = slot
                    .changed
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            if self.closing.load(Ordering::Acquire) {
                return Err(closing());
            }
            Self::validate_reservation(&state, &reservation, chat)?;
            if let Some(handle) = &state.handle {
                if !terminal(handle.control.snapshot().thread_state) {
                    return Ok(handle.clone());
                }
            }
            state.preparing = true;
            state.owner_prepared = None;
            state.stop_requested = false;
            state.last_start_error = None;
            state.last_start_reason = None;
        }
        let request = NativeChatWorkerStartRequest {
            chat: chat.clone(),
            first_message,
            initial_request_id,
            queue_database,
        };
        // Neither map nor slot lock is held while configuration reads pins/keys.
        let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.factory.prepare(&request)
        }))
        .unwrap_or_else(|_| {
            Err(io::Error::other(
                "Native worker configuration unwound; retained work was not replaced",
            ))
        })
        .and_then(|config| {
            self.validate_config(&request, &config)?;
            Ok(config)
        });
        let mut state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = if self.closing.load(Ordering::Acquire) {
            Err(closing())
        } else if let Err(error) = Self::validate_reservation(&state, &reservation, chat) {
            Err(error)
        } else if state.stop_requested {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Owner cancelled the pending worker launch",
            ))
        } else {
            prepared.and_then(|config| {
                let selection = NativeChatWorkerSelection {
                    model: config.chat.model.clone(),
                    selected_profile: config.selected_profile.clone(),
                    behavior_profile: config.behavior_profile.clone(),
                    runtime_manifest_sha256: config.runtime_manifest.sha256,
                    inference_recipe_sha256: config.inference_recipe.sha256,
                    owner_access: config.owner_access,
                };
                // Direct trusted starts also retain the exact execution slot
                // before the thread can race a new owner preparation. Model
                // residency and the logical chat name are not slot identity.
                state.execution_slot=match &config.launch_authority {
                    Some(crate::native_launch_authority::NativeLaunchAuthority::Registered(authority))=>Some(authority.agent_id().to_owned()),
                    _=>None,
                };
                // No model/tool execution runs on this caller thread.
                let handle = start_native_chat_worker(&self.dispatcher, config)?;
                state.selection = Some(selection);
                state.handle = Some(handle.clone());
                Ok(handle)
            })
        };
        state.preparing = false;
        if let Err(error) = &result {
            eprintln!("Native worker configuration failed: {error}");
            state.last_start_reason=Some(startup_reason(error));
            state.last_start_error = Some(error.to_string().chars().take(2048).collect());
        }
        drop(state);
        slot.changed.notify_all();
        result
    }
    fn validate_selection(state: &SlotState, chat: &ChatRecord) -> io::Result<()> {
        if state.retired {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "This deleted chat cannot launch another worker",
            ));
        }
        if chat.revision < state.minimum_selection_revision {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Saved chat selection changed while worker configuration was preparing",
            ));
        }
        Ok(())
    }
    /// Retain a binding tombstone even when deletion wins before initial launch.
    /// No Core state, project files or owner memory is removed here.
    pub fn retire(&self, chat: &ChatRecord) -> io::Result<bool> {
        let slot = self.slot(chat, true, false)?.expect("create supplied");
        let (handle, changed) = {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = !state.retired;
            Self::advance_control(&mut state)?;
            state.retired = true;
            state.stop_requested = true;
            state.cancelled_through = state.latest_reservation;
            (state.handle.clone(), changed)
        };
        if let Some(handle) = handle {
            handle.control.request_stop();
        }
        slot.changed.notify_all();
        Ok(changed)
    }
    /// Called only after an authenticated owner selection mutation has committed.
    /// Core-binding/read revisions do not raise this floor automatically.
    pub fn selection_changed(&self, chat: &ChatRecord) -> io::Result<bool> {
        let slot = self.slot(chat, true, false)?.expect("create supplied");
        let (handle, changed) = {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = chat.revision > state.minimum_selection_revision;
            Self::advance_control(&mut state)?;
            state.minimum_selection_revision = state.minimum_selection_revision.max(chat.revision);
            (state.handle.clone(), changed)
        };
        if let Some(handle) = handle {
            handle.request_reconfigure();
        }
        slot.changed.notify_all();
        Ok(changed)
    }
    pub fn resume(
        &self,
        chat: &ChatRecord,
        first_message: Option<NativeFirstOwnerMessage>,
        initial_request_id: Option<String>,
        queue_database: PathBuf,
    ) -> io::Result<NativeChatWorkerHandle> {
        self.start(chat, first_message, initial_request_id, queue_database)
    }
    fn validate_config(
        &self,
        request: &NativeChatWorkerStartRequest,
        config: &NativeChatWorkerConfig,
    ) -> io::Result<()> {
        if binding(&config.chat) != binding(&request.chat)
            || config.desktop_state_root != self.desktop_state_root
            || config.chat.target != request.chat.target
            || config.chat.model != request.chat.model
            || config.chat.preferences != request.chat.preferences
            || config.first_message != request.first_message
            || config.initial_client_request_id != request.initial_request_id
            || config.queue_database != request.queue_database
        {
            return Err(mismatch());
        }
        self.validate(&config.chat, true)?;
        if let Some(access) = request.chat.preferences.as_ref().and_then(|p| p.access) {
            if config.owner_access != access {
                return Err(mismatch());
            }
        }
        if request.chat.core_binding.is_none() {
            if let Some(first) = &request.first_message {
                let expected = if first.durable_authorized {
                    crate::owner_intent::DesktopOwnerIntent::DurableOwner
                } else {
                    crate::owner_intent::DesktopOwnerIntent::Ordinary
                };
                if config.owner_intent != expected {
                    return Err(mismatch());
                }
            }
        }
        Ok(())
    }
    /// Deleted/archived metadata is allowed for observation and cleanup controls.
    /// Exact host/chat/CID/agent identity remains mandatory.
    /// Cosmetic sidebar observation of already-owned workers only. No model
    /// admission, filesystem validation, worker creation, or inference occurs.
    pub(crate) fn sidebar_running(&self, chat: &ChatRecord) -> bool {
        let slot = {
            let slots = self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if slots.by_chat.get(&chat.id) != Some(&chat.conversation_id) { return false; }
            slots.by_conversation.get(&chat.conversation_id).cloned()
        };
        let Some(slot) = slot else { return false; };
        if slot.binding.host_id != chat.host_id || slot.binding.agent_id != chat.agent_id
            || slot.binding.chat_id != chat.id { return false; }
        let handle = {
            let state = slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.stop_requested || state.retired { return false; }
            state.handle.clone()
        };
        handle.is_some_and(|handle| {
            matches!(handle.control.snapshot().thread_state,
                crate::native_chat_dispatch::ThreadState::Starting | crate::native_chat_dispatch::ThreadState::Running)
            && matches!(handle.snapshot().phase,
                crate::native_chat_worker::NativeWorkerPhase::Preparing
                | crate::native_chat_worker::NativeWorkerPhase::Working
                | crate::native_chat_worker::NativeWorkerPhase::Recovering)
        })
    }
    pub fn handle(&self, chat: &ChatRecord) -> io::Result<Option<NativeChatWorkerHandle>> {
        let Some(slot) = self.slot(chat, false, false)? else {
            return Ok(None);
        };
        let state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(state.handle.clone())
    }
    pub fn stop(&self, chat: &ChatRecord) -> io::Result<bool> {
        let Some(slot) = self.slot(chat, false, false)? else {
            return Ok(false);
        };
        let (handle, preparing) = {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.stop_requested = true;
            state.last_start_error = None;
            state.last_start_reason = None;
            Self::advance_control(&mut state)?;
            state.cancelled_through = state.latest_reservation;
            (state.handle.clone(), state.preparing)
        };
        if let Some(handle) = &handle {
            handle.control.request_stop();
        }
        slot.changed.notify_all();
        Ok(handle.is_some() || preparing)
    }
    /// Owner Stop cleanup runs only after the old actor has returned. Hold
    /// just this chat's launch lock while signalling its retained jobs, so a
    /// successor cannot create jobs that get mistaken for the stopped actor's.
    pub(crate) fn after_owner_stop<T>(&self, chat:&ChatRecord, cleanup:impl FnOnce()->io::Result<T>)->io::Result<Option<T>> {
        let Some(slot)=self.slot(chat,false,false)? else {return cleanup().map(Some)};
        loop {
            let state=slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.stop_requested || state.latest_reservation > state.cancelled_through {return Ok(None)};
            let running=state.handle.as_ref().is_some_and(|h|!terminal(h.control.snapshot().thread_state));
            if !state.preparing && !running {return cleanup().map(Some)};
            drop(state);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    pub(crate) fn during_owner_stop<T>(&self,chat:&ChatRecord,cleanup:impl FnOnce()->io::Result<T>)->io::Result<Option<T>> {
        let Some(slot)=self.slot(chat,false,false)? else {return cleanup().map(Some)};
        let state=slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.stop_requested || state.latest_reservation>state.cancelled_through {return Ok(None)};
        cleanup().map(Some)
    }
    pub fn wake(&self, chat: &ChatRecord) -> io::Result<bool> {
        let Some(slot)=self.slot(chat,false,false)? else{return Ok(false)};
        let mut state=slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let accepted=match state.handle.as_ref() {
            Some(handle) if handle.idle_yield_committed()=>return Ok(false),
            Some(handle) if !terminal(handle.control.snapshot().thread_state)=>handle.wake_for_delivery(),
            _=>false,
        };
        Self::advance_control(&mut state)?;
        Ok(accepted)
    }
    pub fn reconfigure(&self, chat: &ChatRecord) -> io::Result<bool> {
        if let Some(slot) = self.slot(chat, false, false)? {
            Self::advance_control(
                &mut slot
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )?;
        }
        let Some(handle) = self.handle(chat)? else {
            return Ok(false);
        };
        handle.request_reconfigure();
        Ok(true)
    }
    pub fn snapshot(&self, chat: &ChatRecord) -> io::Result<Option<NativeChatCoordinatorSnapshot>> {
        Ok(self
            .slot(chat, false, false)?
            .map(|slot| Self::observe(&slot)))
    }
    /// Already retained execution-slot identity; never reopens model metadata,
    /// launches a worker, or substitutes the logical peer ID for its device slot.
    pub(crate) fn execution_slot(&self, chat: &ChatRecord) -> io::Result<Option<String>> {
        Ok(self.slot(chat, false, false)?.and_then(|slot|
            slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).execution_slot.clone()))
    }
    pub fn activity(&self, chat: &ChatRecord) -> io::Result<Option<Arc<NativeActivityStore>>> {
        Ok(self.handle(chat)?.and_then(|h| h.activity()))
    }
    fn observe(slot: &Slot) -> NativeChatCoordinatorSnapshot {
        let state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        NativeChatCoordinatorSnapshot {
            binding: slot.binding.clone(),
            preparing: state.preparing || state.owner_prepared.is_some_and(|g|g>state.cancelled_through),
            stop_requested: state.stop_requested,
            retired: state.retired,
            minimum_selection_revision: state.minimum_selection_revision,
            worker: state.handle.as_ref().map(|h| h.snapshot()),
            thread: state.handle.as_ref().map(|h| h.control.snapshot()),
            selection: state.selection.clone(),
            last_start_error: state.last_start_error.clone(),
            startup_reason: state.last_start_reason.clone(),
        }
    }
    /// Snapshot only. No observation launches/restarts a worker or invokes factory.
    pub fn active(&self) -> Vec<NativeChatCoordinatorSnapshot> {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_conversation
            .values()
            .cloned()
            .collect::<Vec<_>>();
        slots.iter().map(|s| Self::observe(s)).collect()
    }

    pub(crate) fn maintenance_chat_ids(&self) -> Vec<String> {
        use crate::native_chat_dispatch::ThreadState;
        use crate::native_chat_worker::NativeWorkerPhase;

        self.active()
            .into_iter()
            .filter(|slot| {
                slot.preparing
                    || (slot.thread.as_ref().is_some_and(|thread| {
                        matches!(thread.thread_state, ThreadState::Starting | ThreadState::Running)
                    }) && slot.worker.as_ref().is_some_and(|worker| {
                        matches!(worker.phase, NativeWorkerPhase::Preparing | NativeWorkerPhase::Working | NativeWorkerPhase::Recovering)
                    }))
            })
            .map(|slot| slot.binding.chat_id)
            .collect()
    }
    /// Foreground/preparation quiescence only; independently retained background
    /// jobs are not declared stopped or successful by this observation.
    pub fn is_quiescent(&self) -> bool {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_conversation
            .values()
            .cloned()
            .collect::<Vec<_>>();
        self.dispatcher.is_quiescent()
            && slots.iter().all(|slot| {
                !slot
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .preparing
            })
    }
    /// Request cancellation; returned snapshots are NOT a quiescence/success claim.
    pub fn shutdown(&self) {
        self.closing.store(true, Ordering::Release);
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_conversation
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for slot in slots {
            let handle = {
                let mut s = slot
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                s.stop_requested = true;
                s.handle.clone()
            };
            if let Some(h) = handle {
                h.control.request_stop();
            }
            slot.changed.notify_all();
        }
        self.dispatcher.request_exit();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owned_job_cleanup_requires_stop_and_never_runs_after_a_new_reservation() {
        let (_t,app,chat)=fixture();
        let factory=Arc::new(|_:&NativeChatWorkerStartRequest|->io::Result<NativeChatWorkerConfig>{Err(invalid("component fixture"))});
        let c=NativeChatCoordinator::new("H1".into(),app,factory).unwrap();
        c.capture_control_token(&chat).unwrap();
        assert_eq!(c.after_owner_stop(&chat,||panic!("must not cancel without Stop")).unwrap(),None::<()>);
        c.stop(&chat).unwrap();
        assert_eq!(c.during_owner_stop(&chat,||Ok(5)).unwrap(),Some(5));
        assert_eq!(c.after_owner_stop(&chat,||Ok(7)).unwrap(),Some(7));
        let _reservation=c.reserve_start(&chat).unwrap();
        assert_eq!(c.during_owner_stop(&chat,||panic!("must not cancel successor jobs")).unwrap(),None::<()>);
        assert_eq!(c.after_owner_stop(&chat,||panic!("must not cancel successor jobs")).unwrap(),None::<()>);
    }
    #[test]
    fn owned_job_stop_signals_before_slow_preparation_finishes_then_sweeps_afterwards() {
        let (_t,app,chat)=fixture();
        let (entered,ready)=std::sync::mpsc::channel();
        let (release,wait)=std::sync::mpsc::channel();
        let wait=Mutex::new(wait);
        let factory=Arc::new(move|_:&NativeChatWorkerStartRequest|->io::Result<NativeChatWorkerConfig>{
            entered.send(()).unwrap();wait.lock().unwrap().recv().unwrap();Err(invalid("component fixture"))
        });
        let c=Arc::new(NativeChatCoordinator::new("H1".into(),app.clone(),factory).unwrap());
        let worker={let c=c.clone();let chat=chat.clone();std::thread::spawn(move||c.start(&chat,None,None,app.join("q.sqlite")))};
        ready.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        c.stop(&chat).unwrap();
        assert_eq!(c.during_owner_stop(&chat,||Ok("existing jobs signalled")).unwrap(),Some("existing jobs signalled"));
        let (done,observe)=std::sync::mpsc::channel();
        let cleanup={let c=c.clone();let chat=chat.clone();std::thread::spawn(move||c.after_owner_stop(&chat,||{done.send(()).unwrap();Ok(())}))};
        assert!(observe.recv_timeout(std::time::Duration::from_millis(40)).is_err());
        release.send(()).unwrap();assert!(worker.join().unwrap().is_err());
        assert_eq!(cleanup.join().unwrap().unwrap(),Some(()));
        observe.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    }
    use crate::owner_ui_registry::{NewChat, OwnerUiRegistry, SelectTarget};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };
    fn fixture() -> (tempfile::TempDir, PathBuf, ChatRecord) {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("app");
        let metadata = t.path().join("metadata");
        let source = t.path().join("owner");
        for p in [&app, &metadata, &source] {
            private_fs::create_directory(p).unwrap();
        }
        let app = app.canonicalize().unwrap();
        let source = source.canonicalize().unwrap();
        let mut registry = OwnerUiRegistry::open(&metadata, &app, "H1").unwrap();
        let chat = registry
            .create_chat(NewChat {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Coordinator metadata unit".into(),
                host_id: "H1".into(),
                agent_id: "D1".into(),
                target: SelectTarget::General(source),
                conversation_id: None,
                model: None,
                created_ms: 1,
            })
            .unwrap();
        (t, app, chat)
    }
    #[test]
    fn comparison_pause_token_fences_later_owner_stop_selection_and_backend_restart() {
        let (_temp, app, chat) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let factory: Arc<dyn NativeChatWorkerFactory> = Arc::new(
            move |_: &NativeChatWorkerStartRequest| -> io::Result<NativeChatWorkerConfig> {
                observed.fetch_add(1, Ordering::SeqCst);
                Err(invalid("component-only factory never runs inference"))
            },
        );
        let coordinator =
            NativeChatCoordinator::new("H1".into(), app.clone(), factory.clone()).unwrap();
        coordinator.reserve_start(&chat).unwrap();
        let before_stop=coordinator.stop_control_token(&chat).unwrap();
        coordinator.stop(&chat).unwrap();
        assert_ne!(before_stop,coordinator.stop_control_token(&chat).unwrap());
        let pause = coordinator.control_token(&chat).unwrap().unwrap();
        coordinator.stop(&chat).unwrap();
        assert!(
            coordinator
                .reserve_start_if_unchanged(&chat, &pause)
                .is_err()
        );
        let pause = coordinator.control_token(&chat).unwrap().unwrap();
        coordinator
            .reserve_start_if_unchanged(&chat, &pause)
            .unwrap();
        assert!(
            coordinator
                .reserve_start_if_unchanged(&chat, &pause)
                .is_err()
        );
        let before_selection = coordinator.control_token(&chat).unwrap().unwrap();
        coordinator.selection_changed(&chat).unwrap();
        assert!(
            coordinator
                .reserve_start_if_unchanged(&chat, &before_selection)
                .is_err()
        );
        let before_wake = coordinator.control_token(&chat).unwrap().unwrap();
        let fenced = coordinator
            .reserve_start_if_unchanged(&chat, &before_wake)
            .unwrap();
        let stop_before_wake=coordinator.stop_control_token(&chat).unwrap();
        coordinator.wake(&chat).unwrap();
        assert_eq!(stop_before_wake,coordinator.stop_control_token(&chat).unwrap(),"Inbox wakes must not revoke a deferred access change");
        assert!(
            coordinator
                .reserve_start_if_unchanged(&chat, &before_wake)
                .is_err()
        );
        let slot = coordinator.slot(&chat, false, false).unwrap().unwrap();
        let state = slot.state.lock().unwrap();
        assert!(NativeChatCoordinator::validate_reservation(&state, &fenced, &chat).is_err());
        drop(state);
        let old_backend = coordinator.control_token(&chat).unwrap().unwrap();
        let successor = NativeChatCoordinator::new("H1".into(), app, factory).unwrap();
        assert!(
            successor
                .reserve_start_if_unchanged(&chat, &old_backend)
                .is_err()
        );
        assert_ne!(stop_before_wake,successor.stop_control_token(&chat).unwrap(),"A previous backend cannot authorize automatic access continuation");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn inactive_owner_edit_fences_comparison_but_preserves_ordinary_launch_and_stop_watermark() {
        let (_temp, app, chat) = fixture();
        let calls=Arc::new(AtomicUsize::new(0));let observed=calls.clone();
        let factory:Arc<dyn NativeChatWorkerFactory>=Arc::new(move|_:&NativeChatWorkerStartRequest|->io::Result<NativeChatWorkerConfig>{observed.fetch_add(1,Ordering::SeqCst);Err(invalid("No runtime in inactive edit component test"))});
        let coordinator=NativeChatCoordinator::new("H1".into(),app,factory).unwrap();
        let ordinary=coordinator.reserve_start(&chat).unwrap();
        let before=coordinator.control_token(&chat).unwrap().unwrap();
        let stop=coordinator.stop_control_token(&chat).unwrap();
        let result=coordinator.with_inactive_control(&chat,||Err::<(),_>("domain-specific goal error")).unwrap();
        assert_eq!(result,Err("domain-specific goal error"));
        assert_eq!(stop,coordinator.stop_control_token(&chat).unwrap());
        let slot=coordinator.slot(&chat,false,false).unwrap().unwrap();
        {
            let state=slot.state.lock().unwrap();
            NativeChatCoordinator::validate_reservation(&state,&ordinary,&chat).unwrap();
        }
        assert!(coordinator.reserve_start_if_unchanged(&chat,&before).is_err());
        slot.state.lock().unwrap().preparing=true;
        assert!(coordinator.with_inactive_control(&chat,||panic!("An active preparation must not enter the Core edit")).is_err());
        slot.state.lock().unwrap().preparing=false;
        coordinator.retire(&chat).unwrap();
        assert!(coordinator.with_inactive_control(&chat,||panic!("A retired chat must not enter the Core edit")).is_err());
        assert_eq!(calls.load(Ordering::SeqCst),0);
    }
    #[test]
    fn exact_host_chat_conversation_agent_and_retired_lookup_have_no_factory_side_effects() {
        let (_t, app, chat) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let f = Arc::new(
            move |_: &NativeChatWorkerStartRequest| -> io::Result<NativeChatWorkerConfig> {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(invalid(
                    "no model/resources in metadata-only component test",
                ))
            },
        );
        let c = NativeChatCoordinator::new("H1".into(), app.clone(), f).unwrap();
        assert!(c.handle(&chat).unwrap().is_none());
        assert!(c.active().is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let mut wrong = chat.clone();
        wrong.host_id = "H2".into();
        assert!(
            c.start(&wrong, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            c.start(&chat, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        wrong = chat.clone();
        wrong.conversation_id = ConversationId::new();
        assert!(c.handle(&wrong).is_err());
        wrong = chat.clone();
        wrong.agent_id = "D2".into();
        assert!(c.handle(&wrong).is_err());
        let mut retired = chat;
        retired.state = RecordState::Deleted;
        assert!(c.handle(&retired).unwrap().is_none());
        assert!(!c.stop(&retired).unwrap());
        assert!(
            c.start(&retired, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn failed_or_panicked_preparation_is_recoverable_and_never_poisoned_admission() {
        let (_t, app, chat) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let factory = Arc::new(
            move |_: &NativeChatWorkerStartRequest| -> io::Result<NativeChatWorkerConfig> {
                if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("synthetic factory panic")
                };
                Err(invalid("explicit retry reached same factory"))
            },
        );
        let c = NativeChatCoordinator::new("H1".into(), app.clone(), factory).unwrap();
        assert!(
            c.start(&chat, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert!(!c.snapshot(&chat).unwrap().unwrap().preparing);
        assert!(
            c.resume(&chat, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(c.handle(&chat).unwrap().is_none());
    }
    #[test]
    fn slow_factory_never_holds_global_map_or_blocks_other_chat_observation_and_shutdown() {
        let (_t, app, chat) = fixture();
        let (tx, rx) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let wait = Mutex::new(wait);
        let f = Arc::new(
            move |_: &NativeChatWorkerStartRequest| -> io::Result<NativeChatWorkerConfig> {
                tx.send(()).unwrap();
                wait.lock().unwrap().recv().unwrap();
                Err(invalid("component preparation only; no worker launched"))
            },
        );
        let c = Arc::new(NativeChatCoordinator::new("H1".into(), app.clone(), f).unwrap());
        let owner = c.clone();
        let original = chat.clone();
        let queue = app.join("queue.sqlite");
        let worker = std::thread::spawn(move || owner.start(&original, None, None, queue));
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert!(c.snapshot(&chat).unwrap().unwrap().preparing);
        let mut other = chat.clone();
        other.id = uuid::Uuid::new_v4().to_string();
        other.conversation_id = ConversationId::new();
        assert!(c.handle(&other).unwrap().is_none());
        assert_eq!(c.active().len(), 1);
        c.shutdown();
        assert!(c.active()[0].stop_requested);
        release.send(()).unwrap();
        assert!(worker.join().unwrap().is_err());
        assert!(!c.active()[0].preparing);
        assert!(
            c.start(&other, None, None, app.join("other.sqlite"))
                .is_err()
        );
    }
    #[test]
    fn deleted_tombstone_and_selection_floor_reject_stale_records_before_factory() {
        let (_t, app, chat) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let c = NativeChatCoordinator::new(
            "H1".into(),
            app.clone(),
            Arc::new(
                move |_: &NativeChatWorkerStartRequest| -> io::Result<NativeChatWorkerConfig> {
                    count.fetch_add(1, Ordering::SeqCst);
                    Err(invalid("component preparation only"))
                },
            ),
        )
        .unwrap();
        let mut updated = chat.clone();
        updated.revision += 1;
        assert!(c.selection_changed(&updated).unwrap());
        assert!(
            c.start(&chat, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            c.start(&updated, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut deleted = updated.clone();
        deleted.state = RecordState::Deleted;
        assert!(c.retire(&deleted).unwrap());
        assert!(!c.retire(&deleted).unwrap());
        assert!(
            c.start(&updated, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(c.snapshot(&deleted).unwrap().unwrap().retired);
        let mut absent = chat.clone();
        absent.id = uuid::Uuid::new_v4().to_string();
        absent.conversation_id = ConversationId::new();
        assert!(c.retire(&absent).unwrap());
        assert!(
            c.start(&absent, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn retirement_or_selection_change_while_factory_waits_wins_registration() {
        for retire in [false, true] {
            let (_t, app, chat) = fixture();
            let (entered, entry) = mpsc::channel();
            let (release, wait) = mpsc::channel();
            let wait = Mutex::new(wait);
            let c = Arc::new(NativeChatCoordinator::new("H1".into(), app.clone(), Arc::new(
                move |_: &NativeChatWorkerStartRequest| -> io::Result<NativeChatWorkerConfig> {
                    entered.send(()).unwrap();
                    wait.lock().unwrap().recv().unwrap();
                    Err(invalid("factory sentinel: must be superseded by owner mutation"))
                })).unwrap());
            let launch = c.clone();
            let stale = chat.clone();
            let queue = app.join("queue.sqlite");
            let thread = std::thread::spawn(move || launch.start(&stale, None, None, queue));
            entry
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let mut updated = chat.clone();
            updated.revision += 1;
            if retire {
                updated.state = RecordState::Deleted;
                c.retire(&updated).unwrap();
            } else {
                c.selection_changed(&updated).unwrap();
            }
            release.send(()).unwrap();
            let error = thread.join().unwrap().err().expect("superseded launch");
            assert!(!error.to_string().contains("factory sentinel"));
            let snapshot = c.snapshot(&updated).unwrap().unwrap();
            assert!(!snapshot.preparing);
            assert!(snapshot.thread.is_none());
            assert!(snapshot.worker.is_none());
        }
    }
    #[test]
    fn stop_cancels_deferred_reservation_but_explicit_future_resume_can_prepare() {
        let (_t, app, chat) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let c = NativeChatCoordinator::new(
            "H1".into(),
            app.clone(),
            Arc::new(
                move |_: &NativeChatWorkerStartRequest| -> io::Result<NativeChatWorkerConfig> {
                    count.fetch_add(1, Ordering::SeqCst);
                    Err(invalid("component preparation only"))
                },
            ),
        )
        .unwrap();
        let old = c.reserve_start(&chat).unwrap();
        assert!(!c.stop(&chat).unwrap());
        assert!(
            c.start_reserved(old, &chat, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let next = c.reserve_start(&chat).unwrap();
        assert!(
            c.start_reserved(next, &chat, None, None, app.join("queue.sqlite"))
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn deferred_stop_fence_ignores_inbox_wakes_but_rejects_stop_and_backend_restart() {
        let (_temp,app,chat)=fixture();
        let factory:Arc<dyn NativeChatWorkerFactory>=Arc::new(|_:&NativeChatWorkerStartRequest|->io::Result<NativeChatWorkerConfig>{Err(invalid("No model in stop-fence component test"))});
        let c=NativeChatCoordinator::new("H1".into(),app.clone(),factory.clone()).unwrap();
        let original=c.reserve_start(&chat).unwrap();
        let fence=c.reserved_stop_control_token(&chat,&original).unwrap();
        c.reserve_start(&chat).unwrap();
        assert!(c.reserve_start_if_stop_unchanged(&chat,&fence).is_ok());
        c.stop(&chat).unwrap();
        assert!(c.reserved_stop_control_token(&chat,&original).is_err());
        assert!(c.reserve_start_if_stop_unchanged(&chat,&fence).is_err());
        let fresh=c.stop_control_token(&chat).unwrap().unwrap();
        assert!(fence.precedes_stop(&fresh));
        assert!(!fresh.precedes_stop(&fence));
        assert!(c.reserve_start_if_stop_unchanged(&chat,&fresh).is_ok());
        let reboot=NativeChatCoordinator::new("H1".into(),app,factory).unwrap();
        assert!(reboot.reserve_start_if_stop_unchanged(&chat,&fresh).is_err());
    }
    struct OwnerHookFactory {
        calls: Arc<AtomicUsize>,
        entered: Option<mpsc::Sender<()>>,
        release: Option<Mutex<mpsc::Receiver<()>>>,
        fail: bool,
    }
    impl NativeChatWorkerFactory for OwnerHookFactory {
        fn prepare(&self, _: &NativeChatWorkerStartRequest) -> io::Result<NativeChatWorkerConfig> {
            Err(invalid("No worker/model in owner-hook component fixture"))
        }
        fn prepare_owner_start(
            &self,
            _: &NativeChatWorkerStartRequest,
            allow_new_solo: bool,
        ) -> io::Result<()> {
            assert!(allow_new_solo);
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(entered) = &self.entered {
                entered.send(()).unwrap();
            }
            if let Some(release) = &self.release {
                release.lock().unwrap().recv().unwrap();
            }
            if self.fail {
                Err(invalid("Synthetic retained owner-preparation failure"))
            } else {
                Ok(())
            }
        }
    }
    #[test]
    fn owner_hook_checks_reservation_and_retains_failure_without_starting_worker() {
        let (_temp, app, chat) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let c = NativeChatCoordinator::new(
            "H1".into(),
            app.clone(),
            Arc::new(OwnerHookFactory {
                calls: calls.clone(),
                entered: None,
                release: None,
                fail: true,
            }),
        )
        .unwrap();
        let request = NativeChatWorkerStartRequest {
            chat: chat.clone(),
            first_message: None,
            initial_request_id: None,
            queue_database: app.join("queue.sqlite"),
        };
        let old = c.reserve_start(&chat).unwrap();
        c.stop(&chat).unwrap();
        assert!(c.prepare_owner_start(&old, &request, true).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let fresh = c.reserve_start(&chat).unwrap();
        assert!(c.prepare_owner_start(&fresh, &request, true).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let state = c.snapshot(&chat).unwrap().unwrap();
        assert!(!state.preparing);
        assert!(state.worker.is_none());
        assert!(
            state
                .last_start_error
                .unwrap()
                .contains("owner-preparation failure")
        );
    }
    #[test]
    fn owner_hook_io_holds_no_map_locks_and_stop_selection_retire_exit_win_postcheck() {
        for mutation in 0..4 {
            let (_temp, app, chat) = fixture();
            let (entered, seen) = mpsc::channel();
            let (release, wait) = mpsc::channel();
            let c = Arc::new(
                NativeChatCoordinator::new(
                    "H1".into(),
                    app.clone(),
                    Arc::new(OwnerHookFactory {
                        calls: Arc::new(AtomicUsize::new(0)),
                        entered: Some(entered),
                        release: Some(Mutex::new(wait)),
                        fail: false,
                    }),
                )
                .unwrap(),
            );
            let ticket = c.reserve_start(&chat).unwrap();
            let request = NativeChatWorkerStartRequest {
                chat: chat.clone(),
                first_message: None,
                initial_request_id: None,
                queue_database: app.join("queue.sqlite"),
            };
            let running = c.clone();
            let thread =
                std::thread::spawn(move || running.prepare_owner_start(&ticket, &request, true));
            seen.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let mut unrelated = chat.clone();
            unrelated.id = uuid::Uuid::new_v4().to_string();
            unrelated.conversation_id = ConversationId::new();
            assert!(c.handle(&unrelated).unwrap().is_none());
            match mutation {
                0 => {
                    c.stop(&chat).unwrap();
                }
                1 => {
                    let mut updated = chat.clone();
                    updated.revision += 1;
                    c.selection_changed(&updated).unwrap();
                }
                2 => {
                    c.retire(&chat).unwrap();
                }
                _ => c.shutdown(),
            }
            release.send(()).unwrap();
            assert!(thread.join().unwrap().is_err());
            let state = c.snapshot(&chat).unwrap().unwrap();
            assert!(state.last_start_error.is_some());
            assert!(!state.preparing);
            assert!(state.worker.is_none());
        }
    }
}

#[cfg(test)]
mod assignment_slot_tests {
    use super::*;
    use crate::owner_ui_registry::{OwnerUiRegistry,NewChat,SelectTarget};
    use std::sync::atomic::AtomicUsize;
    struct Factory(Arc<AtomicUsize>);
    impl NativeChatWorkerFactory for Factory {
        fn owner_execution_slot(&self,_:&NativeChatWorkerStartRequest)->io::Result<Option<String>> {Ok(Some("D1".into()))}
        fn prepare_owner_start(&self,_:&NativeChatWorkerStartRequest,_:bool)->io::Result<()> {self.0.fetch_add(1,Ordering::SeqCst);Ok(())}
        fn prepare(&self,_:&NativeChatWorkerStartRequest)->io::Result<NativeChatWorkerConfig> {Err(io::Error::other("No model in registered slot concurrency component fixture"))}
    }
    #[test]
    fn prepared_slot_is_busy_until_exact_stop_and_observation_is_sanitized() {
        let temp=tempfile::tempdir().unwrap();let app=temp.path().join("app");let meta=temp.path().join("meta");
        for p in [&app,&meta] {private_fs::create_directory(p).unwrap();}
        let app=app.canonicalize().unwrap();let mut registry=OwnerUiRegistry::open(&meta,&app,"H1").unwrap();
        let mut chat=||registry.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"ordinary".into(),host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(app.clone()),conversation_id:None,model:None,created_ms:1}).unwrap();
        let a=chat();let b=chat();let calls=Arc::new(AtomicUsize::new(0));
        let coordinator=NativeChatCoordinator::new("H1".into(),app.clone(),Arc::new(Factory(calls.clone()))).unwrap();
        let request=|chat:ChatRecord|NativeChatWorkerStartRequest{chat,first_message:None,initial_request_id:None,queue_database:app.join("queue.sqlite")};
        let ra=coordinator.reserve_start(&a).unwrap();coordinator.prepare_owner_start(&ra,&request(a.clone()),true).unwrap();
        assert_eq!(coordinator.maintenance_chat_ids(), vec![a.id.clone()]);
        let rb=coordinator.reserve_start(&b).unwrap();let err=coordinator.prepare_owner_start(&rb,&request(b.clone()),true).unwrap_err();
        assert_eq!(err.kind(),io::ErrorKind::WouldBlock);assert_eq!(calls.load(Ordering::SeqCst),1);
        let snapshot=coordinator.snapshot(&b).unwrap().unwrap();assert_eq!(snapshot.startup_reason.unwrap().code,"agent_busy");
        coordinator.stop(&a).unwrap();coordinator.prepare_owner_start(&rb,&request(b.clone()),true).unwrap();assert_eq!(calls.load(Ordering::SeqCst),2);
        assert_eq!(coordinator.maintenance_chat_ids(), vec![b.id.clone()]);
        assert!(coordinator.prepare_owner_start(&ra,&request(a),true).is_err(),"Stale owner fence cannot steal back a prepared slot");
        assert!(!app.join("tool-runtime").exists());
    }
}
