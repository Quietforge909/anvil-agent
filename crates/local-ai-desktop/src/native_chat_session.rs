//! Native owner chat bootstrap into the unchanged cumulative session engine.
//! No tool executor, model adapter, transcript or project copy is introduced.
use crate::cumulative_agent_session::{
    CumulativeAgentSessionError, CumulativeAgentSessionScope, CumulativeAgentSessionStore,
};
use crate::{
    execution_context::{DesktopExecutionContext, DesktopProjectTarget},
    native_owner_intake::{self, NativeOwnerIntakeReceipt},
    native_runtime_profile::NativeSelectedProfile,
    owner_intent::DesktopOwnerIntent,
    owner_ui_registry::{ChatRecord, ChatTarget, OwnerAccessMode, RecordState},
    platform::*,
};
use local_ai_core::*;
use local_ai_host::{
    filesystem::{OpenError, Root},
    private_fs,
};
use local_ai_memory::*;
use local_ai_project::{ProjectCatalog, WorkspaceGrantRegistration};
use local_ai_tools::*;
use serde::{Deserialize, Serialize};
use serde_json::{json,Value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
const RECORD: &str = "native-chat-bootstrap.json";
const MAX_RECORD: u64 = 1024 * 1024;
const LEASE_MS: i64 = 30 * 60 * 1000;
const HARD_EPISODE_MS: i64 = 24 * 60 * 60 * 1000;
#[derive(Debug, thiserror::Error)]
pub enum NativeChatSessionError {
    #[error("A new native chat requires its retained first owner message")]
    MissingFirstMessage,
    #[error(
        "This chat already names retained Core work and requires its existing-session recovery route; no replacement task was created"
    )]
    ExistingCoreRecovery,
    #[error("Native chat/session/host/profile binding differs from the owner selection")]
    Binding,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Platform(#[from] CumulativePlatformError),
    #[error(transparent)]
    Intake(#[from] native_owner_intake::IntakeError),
    #[error(transparent)]
    Workflow(#[from] AgentWorkflowError),
    #[error(transparent)]
    Project(#[from] local_ai_project::ProjectCatalogError),
    #[error(transparent)]
    Memory(#[from] MemoryStoreError),
    #[error(transparent)]
    Context(#[from] crate::execution_context::DesktopExecutionContextError),
    #[error(transparent)]
    Session(#[from] CumulativeAgentSessionError),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
}
type Result<T> = std::result::Result<T, NativeChatSessionError>;
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeFirstOwnerMessage {
    pub request_id: String,
    pub text: String,
    pub received_at_ms: i64,
    pub owner_iana_zone: String,
    pub durable_authorized: bool,
}
/// Trusted desktop host observation, supplied by the owner service, never model arguments.
/// The service retains the actual observation source; raw bytes are evidence, not a claim
/// of confinement or current liveness of an historical worker registration.
pub struct NativeHostObservation<'a> {
    pub execution_host_id: &'a str,
    pub boot_observation: &'a [u8],
}
pub struct NativeChatOpenRequest<'a> {
    pub desktop_state_root: &'a Path,
    pub chat: &'a ChatRecord,
    pub config_template: &'a PlatformConfig,
    pub logical_profile_id: ProfileId,
    pub selected_profile: &'a NativeSelectedProfile,
    pub behavior_profile: &'a NativeSelectedProfile,
    pub owner_access: OwnerAccessMode,
    pub owner_intent: DesktopOwnerIntent,
    pub first_message: Option<&'a NativeFirstOwnerMessage>,
    pub host: NativeHostObservation<'a>,
    pub now_ms: i64,
    pub observed_at: &'a str,
    pub remaining_attempts: u64,
    /// Exact authenticated selection from the existing supported workbench
    /// capability inventory; not model arguments or a new inferred default.
    pub approved_capabilities: &'a [String],
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    version: u16,
    chat_id: String,
    conversation_id: ConversationId,
    host_id: String,
    agent_id: String,
    target: ChatTarget,
    first: NativeFirstOwnerMessage,
    request: AgentGoalPlanStartRequest,
    workbench_id: WorkbenchId,
    grant_id: WorkspaceGrantId,
    execution_approval_event: EventId,
    capsule_id: CapsuleId,
    checkpoint_id: CheckpointId,
    checkpoint_event_id: EventId,
    executable_sha256: Sha256Digest,
    host_boot_sha256: Sha256Digest,
    remaining_attempts: u64,
    initial_observed_at: String,
}
#[derive(Clone, Debug, Serialize)]
pub enum NativeLeaseReadiness {
    Ready {
        lease: WorkerLeaseHead,
        checkpoint: WorkerCheckpoint,
    },
    /// Service must use existing exact pending-action/inference reconciliation
    /// before release/expiry takeover; no side effect is replayed by bootstrap.
    Reconciliation {
        lease: WorkerLeaseHead,
        checkpoint: Option<WorkerCheckpoint>,
        reason: String,
    },
}
pub struct NativeChatSession {
    pub platform: CumulativePlatform,
    pub catalog: ProjectCatalog,
    pub context: DesktopExecutionContext,
    pub intake: NativeOwnerIntakeReceipt,
    pub lease: NativeLeaseReadiness,
    pub logical_profile_id: ProfileId,
    pub initial_continuation: String,
    pub initial_continuation_evidence_sha256: Sha256Digest,
    pub selected_profile: NativeSelectedProfile,
    pub behavior_profile: NativeSelectedProfile,
    pub owner_access: OwnerAccessMode,
}
/// After the coordinator fences the old actor, reconcile only an exact retained
/// clean terminal result through the existing scheduler. No request is executed
/// or replayed, and no goal, FIFO, mailbox or independent job is reassigned.
pub(crate) fn verify_assignment_model_settled(app:&Path, chat:&ChatRecord, config_template:&PlatformConfig)->io::Result<()> {
    fn convert(e:impl std::fmt::Display)->io::Error {io::Error::other(e.to_string())}
    let folder=app.join("tool-runtime/chats").join(chat.conversation_id.to_string());
    if !folder.try_exists()? {
        return if chat.core_binding.is_none(){Ok(())}else{Err(io::Error::other("Retained Core binding needs reconciliation"))};
    }
    let root=Root::open(&folder).map_err(convert)?;
    if root.path()!=folder || !private_fs::is_owner_private(&folder)? {return Err(io::Error::other("Retained chat custody changed"));}
    let Some(mut seed)=read_record(&root).map_err(convert)? else {
        if chat.core_binding.is_none() && !folder.join("core/memory.db").try_exists()?
            && !folder.join("native-live-model.json").try_exists()? {return Ok(());}
        return Err(io::Error::other("Retained startup state needs reconciliation"));
    };
    if let Some(relocation)=crate::service::read_device_relocation(&folder,app)? {
        if relocation.destination_chat.id!=chat.id||relocation.destination_chat.host_id!=chat.host_id||relocation.destination_chat.target!=chat.target {
            return Err(io::Error::other("Imported chat binding changed"));
        }
        seed.host_id=chat.host_id.clone();seed.agent_id=chat.agent_id.clone();seed.target=chat.target.clone();seed.grant_id=relocation.destination_grant_id;
    }
    if seed.version!=1 || chat.core_binding.as_ref().is_some_and(|binding|binding.conversation_id!=chat.conversation_id
        || binding.source_project_id!=chat.target.source_project_id()
        || binding.session.as_ref().is_some_and(|session|session.task_id!=seed.request.task_id || session.owner_id!=seed.request.approval.owner_id || session.workbench_id!=seed.workbench_id))
        || seed.chat_id!=chat.id || seed.conversation_id!=chat.conversation_id || seed.host_id!=chat.host_id
        || seed.agent_id!=chat.agent_id || seed.target!=chat.target {
        return Err(io::Error::other("Retained chat identity changed"));
    }
    let _lock=lock(&root).map_err(convert)?;
    let database=folder.join("core/memory.db");
    let evidence=local_ai_store::EvidenceStore::open_existing(folder.join("core/evidence"),64*1024*1024).map_err(convert)?;
    reconcile_local_dispatch_after_host_reboot(&folder,config_template).map_err(|e|io::Error::other(format!("reboot dispatch reconciliation: {e}")))?;
    let memory=ReadOnlyMemoryView::open(&database,std::time::Duration::from_secs(2)).map_err(convert)?;
    let terminal=memory.settled_model_runtime(seed.request.task_id,&evidence).map_err(convert)?;
    let held=memory.model_permit_head().map_err(convert)?.and_then(|p|p.current_turn_id);
    drop(memory);
    if let Some(turn)=held {
        let terminal=terminal.filter(|t|t.turn_id==turn && t.runtime_disposition!=ModelRuntimeDisposition::Quarantined)
            .ok_or_else(||io::Error::other("Exact terminal runtime proof is absent"))?;
        let now=terminal.completed_at_ms;
        // Use the same nonblocking writer lock as every native Core owner.
        // The bootstrap lock alone does not exclude other Core controllers.
        let mut platform=open_assignment_reconciliation_core(&folder,config_template,now)?;
        if platform.memory().model_permit_head().map_err(convert)?.and_then(|p|p.current_turn_id)!=Some(turn)
            || platform.memory().model_turn_terminal_result(terminal.execution_id,platform.evidence()).map_err(convert)?.as_ref()!=Some(&terminal) {
            return Err(io::Error::other("Retained model boundary changed during reconciliation"));
        }
        platform.settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id:terminal.execution_id,event_id:EventId::new(),notification_id:NotificationId::new(),occurred_at_ms:now,
            rationale:"Exact clean terminal model result reconciled after previous native actor returned; no request replay".into(),
        }).map_err(convert)?;
        drop(platform);
        let memory=ReadOnlyMemoryView::open(&database,std::time::Duration::from_secs(2)).map_err(convert)?;
        memory.settled_model_runtime(seed.request.task_id,&evidence).map_err(convert)?;
        if memory.model_permit_head().map_err(convert)?.is_some_and(|p|p.current_turn_id.is_some()) {
            return Err(io::Error::other("A model permit remains admitted; no reassignment"));
        }
    }
    Ok(())
}
fn open_assignment_reconciliation_core(folder:&Path, template:&PlatformConfig, now:i64)->io::Result<CumulativePlatform> {
    let mut config=template.clone();
    config.state.directory=folder.join("core").canonicalize()?;
    CumulativePlatform::open_owner_monitored(&config,now).map_err(|error|io::Error::other(format!("open retained reconciliation Core: {error}")))
}

// A different actual kernel boot definitively ended same-machine offline
// inference. Retain cancellation/cleanup evidence; never invent a response or
// replay model/tool effects. Same-boot and remote uncertainty remain fenced.
fn reconcile_local_dispatch_after_host_reboot(folder:&Path,config:&PlatformConfig)->io::Result<()> {
    fn convert(error:impl std::fmt::Display)->io::Error {io::Error::other(error.to_string())}
    let now=crate::native_activity::observed_now_ms();
    let mut platform=open_assignment_reconciliation_core(folder,config,now)?;
    let Some(turn)=platform.memory().model_permit_head().map_err(convert)?.and_then(|p|p.current_turn_id)else{return Ok(())};
    let Some(dispatch)=platform.memory().bound_model_dispatch(turn,platform.evidence()).map_err(|e|io::Error::other(format!("load bound dispatch: {e}")))?else{return Ok(())};
    if dispatch.hosted_admission.is_some() || platform.memory().model_turn_terminal_result(dispatch.execution_id,platform.evidence()).map_err(convert)?.is_some(){return Ok(())}
    let request=platform.memory().model_turn_request(turn).map_err(|e|io::Error::other(format!("load pending request: {e}")))?;
    let worker=platform.memory().worker_registration_record(request.worker_id).map_err(|e|io::Error::other(format!("load worker registration: {e}")))?;
    let old=platform.evidence().verify(worker.host_boot_sha256).map_err(convert)?;
    let old=platform.evidence().read_verified(old.sha256,old.bytes,65536).map_err(convert)?;
    let boot=local_ai_host::boot_identity::current_boot_identity()?.evidence_bytes();
    let identity_proof=platform.evidence().verify(dispatch.model_identity_sha256).map_err(convert)?;
    let identity:ModelIdentity=serde_json::from_slice(&platform.evidence().read_verified(identity_proof.sha256,identity_proof.bytes,1024*1024).map_err(convert)?).map_err(convert)?;
    let engine_boot=if can_cancel_after_boot(&old,&boot,&identity){None}else{
        let Some(proof)=wsl_engine_boot_change(&config.state.directory,&dispatch,&identity)?else{return Ok(())};Some(proof)
    };
    let head=platform.memory().model_turn_head(turn).map_err(convert)?;
    let outcome=if head.finish_deadline_at_ms.is_some_and(|deadline|now>=deadline){ModelTurnOutcome::TimedOut}else{ModelTurnOutcome::Cancelled};
    let proof=platform.evidence().put_bytes(&serde_json::to_vec(&json!({"schema":"local-ai.local-inference-host-reboot.v1","turn_id":turn,"execution_id":dispatch.execution_id,"previous_boot_sha256":worker.host_boot_sha256,"current_boot":boot,"engine_boot":engine_boot,"model_identity_sha256":dispatch.model_identity_sha256,"response_unknown":true,"tools_replayed":false,"reason":"Actual execution host or bound WSL engine reboot ended the local offline inference actor"}))?).map_err(convert)?.sha256;
    platform.record_model_turn_terminal_result(&ModelTurnTerminalResultDraft{execution_id:dispatch.execution_id,turn_id:turn,request_id:dispatch.request_id,outcome,response_evidence_sha256:None,failure_evidence_sha256:Some(proof),cleanup_evidence_sha256:proof,hosted_usage_evidence_sha256:None,runtime_disposition:ModelRuntimeDisposition::StoppedCleanly,completed_at_ms:now}).map_err(|e|io::Error::other(format!("record reboot terminal: {e}")))?;
    Ok(())
}
const MAX_RECOVERY_JOURNAL_RECORD:u64=4*1024*1024;
fn read_recovery_record_bytes(path:&Path)->io::Result<Vec<u8>> {
    let meta=fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len()>MAX_RECOVERY_JOURNAL_RECORD || !private_fs::is_owner_private(path)? {
        return Err(io::Error::other("Recovery journal lookup incomplete: unsafe or oversized record"));
    }
    let mut bytes=Vec::new();
    File::open(path)?.take(MAX_RECOVERY_JOURNAL_RECORD+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64>MAX_RECOVERY_JOURNAL_RECORD{return Err(io::Error::other("Recovery journal lookup incomplete: record grew beyond bound"))}
    Ok(bytes)
}
fn find_recovery_record<T>(folder:&Path,mut visitor:impl FnMut(Value)->io::Result<Option<T>>)->io::Result<Option<T>> {
    for entry in fs::read_dir(folder)? {
        let path=entry?.path();
        if path.extension().is_none_or(|x|x!="json"){continue}
        let job:Value=serde_json::from_slice(&read_recovery_record_bytes(&path)?)?;
        if let Some(value)=visitor(job)? {return Ok(Some(value))}
    }
    Ok(None)
}
fn wsl_engine_boot_change(root:&Path,dispatch:&ModelTurnDispatchBinding,identity:&ModelIdentity)->io::Result<Option<Value>> {
    if !cfg!(windows) || identity.locality!=Locality::SameMachine || identity.egress_policy!=EgressPolicy::Offline || identity.runtime!="llama.cpp" || identity.inference_mode!=InferenceMode::Resident{return Ok(None)}
    let folder=root.join("agent-activations");
    if !folder.is_dir(){return Ok(None)}
    // Stream the entire journal with bounded individual records. A truncated
    // search must never masquerade as proof that the exact receipt is absent.
    let previous=find_recovery_record(&folder,|job| {
        let Some(value)=job.get("process").filter(|v|!v.is_null())else{return Ok(None)};
        let process:crate::service::NativeServiceProcessReceipt=serde_json::from_value(value.clone())?;
        let Some(readiness)=job.get("readiness").filter(|r|!r.is_null())else{return Ok(None)};
        let typed_readiness:crate::service::NativeServiceReadinessReceipt=serde_json::from_value(readiness.clone())?;
        if Sha256Digest::hash(&serde_json::to_vec(&typed_readiness)?)!=dispatch.runtime_readiness_evidence_sha256 {return Ok(None)}
        if readiness["process_sha256"]!=json!(Sha256Digest::hash(&serde_json::to_vec(&process)?)) || process.engine_identity_sha256!=dispatch.model_identity_sha256 {return Ok(None)}
        Ok(Some(process))
    })?;
    let Some(process)=previous else{return Ok(None)};
    let Some((old_boot,ticks))=process.start_identity.split_once(':')else{return Ok(None)};
    if ticks.parse::<u64>().is_err(){return Ok(None)}
    let jobs=root.join("native-connector-jobs");if !jobs.is_dir(){return Ok(None)}
    for entry in fs::read_dir(jobs)? {
        let directory = entry?.path();
        // Owner qualification retains <service>.json. Older setup jobs
        // retained <service>-descriptor.json. Only the pinned bytes qualify.
        let mut matched = None;
        for name in [format!("{}.json", process.service_id), format!("{}-descriptor.json", process.service_id)] {
            let path = directory.join(name);
            if !path.is_file() { continue; }
            let bytes = read_recovery_record_bytes(&path)?;
            if Sha256Digest::hash(&bytes) == process.descriptor_sha256 {
                matched = Some(bytes);
                break;
            }
        }
        let Some(bytes) = matched else { continue };
        let descriptor:crate::service::NativeAgentServiceDescriptor=serde_json::from_slice(&bytes)?;
        if descriptor.engine_identity_sha256!=dispatch.model_identity_sha256 || descriptor.adapter.executable.path.file_name().is_none_or(|n|!n.to_string_lossy().eq_ignore_ascii_case("wsl.exe")){continue}
        let a=&descriptor.adapter;
        let Some(i)=a.arguments.iter().position(|x|x=="--distribution")else{continue};let Some(distro)=a.arguments.get(i+1)else{continue};
        if Sha256Digest::hash(&fs::read(&a.executable.path)?)!=a.executable.sha256{return Err(io::Error::other("Pinned engine boot observer changed"))}
        let spec=local_ai_isolation::BoundedCommandSpec{program:a.executable.path.clone(),arguments:vec!["--distribution".into(),distro.into(),"--exec".into(),"/bin/cat".into(),"/proc/sys/kernel/random/boot_id".into()],environment:a.environment.iter().map(|(k,v)|(k.into(),v.into())).collect(),current_directory:a.working_directory.clone(),timeout:std::time::Duration::from_secs(5),terminate_grace:std::time::Duration::from_secs(1),readiness_timeout:std::time::Duration::from_secs(1),readiness_prefix:None,max_stdout_bytes:128,max_stderr_bytes:1024};
        let mut child=local_ai_isolation::BoundedChild::spawn(&spec).map_err(io::Error::other)?;child.release(b"\n").map_err(io::Error::other)?;let observed=child.wait(&mut||false).map_err(io::Error::other)?;
        if !observed.passed() || observed.stdout.truncated{return Ok(None)}
        let raw=observed.stdout.retained_bytes();let new_boot=String::from_utf8_lossy(&raw);let new_boot=new_boot.trim();
        let valid=|s:&str|s.len()==36&&s.bytes().enumerate().all(|(i,b)|if [8,13,18,23].contains(&i){b==b'-'}else{b.is_ascii_hexdigit()});
        if valid(old_boot)&&valid(new_boot)&&old_boot!=new_boot{return Ok(Some(json!({"descriptor_sha256":process.descriptor_sha256,"process":process,"previous_engine_boot":old_boot,"current_engine_boot":new_boot,"readiness_sha256":dispatch.runtime_readiness_evidence_sha256})))}
    }Ok(None)
}
fn can_cancel_after_boot(old:&[u8],current:&[u8],model:&ModelIdentity)->bool {
    let prefix=current.len().saturating_sub(16);
    old.len()==current.len() && prefix>0 && old[..prefix]==current[..prefix] && old!=current
        && current.starts_with(b"local-ai-host-boot-v1\0")
        && model.locality==Locality::SameMachine && model.egress_policy==EgressPolicy::Offline
        && model.inference_mode==InferenceMode::Resident && model.runtime=="llama.cpp"
}
#[cfg(test)]
mod reboot_terminal_tests {
    use super::*;
    #[test]
    fn recovery_lookup_visits_every_record_beyond_old_256_limit_and_errors_on_incomplete_input(){
        let temp=tempfile::tempdir().unwrap();
        for n in 0..300 {
            let path=temp.path().join(format!("job-{n}.json"));
            let mut file=Root::open(temp.path()).unwrap().create_private_child(path.file_name().unwrap().to_str().unwrap(),false).unwrap();
            file.write_all(serde_json::to_string(&json!({"ordinal":n})).unwrap().as_bytes()).unwrap();
        }
        let mut visited=std::collections::BTreeSet::new();
        let found:Option<()>=find_recovery_record(temp.path(),|value|{visited.insert(value["ordinal"].as_u64().unwrap());Ok(None)}).unwrap();
        assert!(found.is_none());assert_eq!(visited.len(),300);
        let path=temp.path().join("oversized.json");
        let file=Root::open(temp.path()).unwrap().create_private_child(path.file_name().unwrap().to_str().unwrap(),false).unwrap();file.set_len(MAX_RECOVERY_JOURNAL_RECORD+1).unwrap();
        assert!(find_recovery_record::<()>(temp.path(),|_|Ok(None)).unwrap_err().to_string().contains("lookup incomplete"));
    }
    #[test]
    fn only_actual_changed_boot_and_offline_local_resident_are_eligible() {
        let mut model=ModelIdentity{model:"fixture".into(),model_revision:"fixture".into(),artifact_sha256:Sha256Digest::hash(b"model"),quantization:"fixture".into(),runtime:"llama.cpp".into(),runtime_revision:"fixture".into(),hardware_profile:"fixture".into(),inference_mode:InferenceMode::Resident,locality:Locality::SameMachine,egress_policy:EgressPolicy::Offline,multimodal_enabled:false};
        let boot=local_ai_host::boot_identity::current_boot_identity().unwrap().evidence_bytes();
        let mut old=boot.clone();*old.last_mut().unwrap()^=1;
        assert!(can_cancel_after_boot(&old,&boot,&model));
        assert!(!can_cancel_after_boot(&boot,&boot,&model));
        assert!(!can_cancel_after_boot(b"unknown",&boot,&model));
        model.egress_policy=EgressPolicy::OwnerAuthorizedSession;
        assert!(!can_cancel_after_boot(&old,&boot,&model));
        model.egress_policy=EgressPolicy::Offline;model.runtime="remote".into();
        assert!(!can_cancel_after_boot(&old,&boot,&model));
    }
}
impl NativeChatSession {
    pub fn open(input: NativeChatOpenRequest<'_>) -> Result<Self> {
        validate_input(&input)?;
        let app = input.desktop_state_root.canonicalize()?;
        if app != input.desktop_state_root || !private_fs::is_owner_private(&app)? {
            return Err(NativeChatSessionError::Binding);
        }
        let chat_root = app
            .join("tool-runtime/chats")
            .join(input.chat.conversation_id.to_string());
        if !chat_root.join(RECORD).exists() && input.chat.core_binding.is_some() {
            return Err(NativeChatSessionError::ExistingCoreRecovery);
        }
        if !chat_root.join(RECORD).exists() && input.first_message.is_none() {
            return Err(NativeChatSessionError::MissingFirstMessage);
        }
        for p in [
            app.join("tool-runtime"),
            app.join("tool-runtime/chats"),
            chat_root.clone(),
            chat_root.join("core"),
        ] {
            private_directory(&p)?;
        }
        let root = Root::open(&chat_root)?;
        let _lock = lock(&root)?;
        let mut config = input.config_template.clone();
        config.state.directory = chat_root.join("core").canonicalize()?;
        let relocation=crate::service::read_device_relocation(&chat_root,&app)?;
        if let Some(relocation)=&relocation {
            if relocation.destination_chat.id!=input.chat.id || relocation.destination_chat.conversation_id!=input.chat.conversation_id
                || relocation.destination_chat.host_id!=input.chat.host_id || relocation.destination_chat.target!=input.chat.target {
                return Err(NativeChatSessionError::Binding);
            }
            let source_core=relocation.source_state_root.join("tool-runtime/chats").join(input.chat.conversation_id.to_string()).join("core");
            CumulativePlatform::authorize_device_state_relocation(&config,&source_core,&relocation.owner_key,&serde_json::to_vec(relocation)?)?;
        }
        let mut platform = CumulativePlatform::open_owner_monitored(&config, input.now_ms)?;
        let executable_sha256 = current_executable_digest()?;
        let host_boot_sha256 = platform
            .evidence()
            .put_bytes(input.host.boot_observation)?
            .sha256;
        let original_seed = match read_record(&root)? {
            Some(seed) => seed,
            None => {
                let seed = make_bootstrap(&platform, &input, executable_sha256, host_boot_sha256)?;
                publish(&root, &seed)?;
                seed
            }
        };
        let mut seed=original_seed.clone();
        if let Some(relocation)=&relocation {
            if seed.chat_id!=relocation.source_chat.id||seed.conversation_id!=relocation.source_chat.conversation_id
                ||seed.host_id!=relocation.source_chat.host_id||seed.agent_id!=relocation.source_chat.agent_id||seed.target!=relocation.source_chat.target {
                return Err(NativeChatSessionError::Binding);
            }
            seed.host_id=input.chat.host_id.clone();seed.agent_id=input.chat.agent_id.clone();seed.target=input.chat.target.clone();seed.grant_id=relocation.destination_grant_id;
        }
        validate_seed(&seed, &input)?;
        let intake = native_owner_intake::initialize_owned_chat(
            &mut platform,
            &chat_root,
            relocation.as_ref().map_or(input.chat,|r|&r.source_chat),
            &seed.first.request_id,
            seed.first.durable_authorized,
            &seed.request,
        )?;
        let active = platform.memory().active_goal_plan(seed.request.task_id)?;
        let node_id = seed.request.node_bindings.by_label["owner-request"];
        let catalog_path;
        let source = match &input.chat.target {
            ChatTarget::Project {
                source_project_id,
                root,
                ..
            } => {
                let activated =
                    platform.activate_directory(&CumulativeDirectoryActivationRequest {
                        registration: WorkspaceGrantRegistration {
                            grant_id: seed.grant_id,
                            owner_id: platform.owner_authority().owner_id,
                            profile_id: input.logical_profile_id,
                            project_id: *source_project_id,
                            name: input.chat.name.clone(),
                            root_path: root.clone(),
                            registered_at: seed.initial_observed_at.clone(),
                        },
                        conversation_id: input.chat.conversation_id,
                        catalog_installed_at: seed.initial_observed_at.clone(),
                        snapshot_observed_at: input.observed_at.into(),
                        index_started_at: input.observed_at.into(),
                        index_completed_at: input.observed_at.into(),
                        attached_at: input.observed_at.into(),
                    })?;
                catalog_path = activated.catalog_state_path;
                DesktopWorkflowSource::Project {
                    grant_id: seed.grant_id,
                    project_id: *source_project_id,
                    canonical_root: root.clone(),
                }
            }
            ChatTarget::General {
                working_directory,
                index_id,
            } => {
                catalog_path = chat_root.join(if relocation.is_some(){"device-project-index.sqlite3"}else{"project-index.sqlite3"});
                DesktopWorkflowSource::General {
                    index_id: *index_id,
                    canonical_root: working_directory.clone(),
                }
            }
        };
        let mut catalog = ProjectCatalog::open(
            catalog_path,
            input.chat.target.index_id(),
            input.chat.target.root(),
            platform.profile().project_limits,
            &seed.initial_observed_at,
        )?;
        catalog.refresh(input.observed_at)?;
        let mut scope = CumulativeAgentSessionScope {
            owner_id: platform.owner_authority().owner_id,
            workbench_id: seed.workbench_id,
            task_id: seed.request.task_id,
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            plan_integrity_sha256: active.plan.integrity_sha256,
            node_id,
        };
        if let Some(relocation)=&relocation {
            let authorization=platform.evidence().put_bytes(&serde_json::to_vec(relocation)?)?.sha256;
            // No workbench is created or replaced here. Rebind the exact copied
            // sealed desktop workbench and keep its original receipt/history.
            platform.agent_workflows().authorize_desktop_device_relocation(platform.memory(),platform.evidence(),Some(platform.workspace_grants()),seed.workbench_id,&input.chat.host_id,source.clone(),authorization)?;
        }
        let existing = platform
            .agent_workflows()
            .workbench_storage_kind(seed.workbench_id)?;
        if existing.is_some() {
            if existing != Some(WorkbenchStorageKind::DesktopShared) {
                return Err(NativeChatSessionError::Binding);
            }
            let b = platform.agent_workflows().recover_desktop_tool_binding(
                platform.memory(),
                platform.evidence(),
                Some(platform.workspace_grants()),
                seed.workbench_id,
                &input.chat.host_id,
            )?;
            scope.plan_id = b.plan_id;
            scope.plan_revision = b.plan_revision;
            scope.plan_integrity_sha256 = b.plan_integrity_sha256;
            scope.node_id = b.node_id;
        }
        let target = match &input.chat.target {
            ChatTarget::Project {
                source_project_id,
                root,
                ..
            } => DesktopProjectTarget::Project {
                project_id: *source_project_id,
                root: root.clone(),
            },
            ChatTarget::General {
                working_directory,
                index_id,
            } => DesktopProjectTarget::General {
                index_id: *index_id,
                working_directory: working_directory.clone(),
            },
        };
        let context = DesktopExecutionContext::for_owned_chat(
            input.chat.host_id.clone(),
            input.chat.agent_id.clone(),
            input.chat.conversation_id,
            scope.clone(),
            target,
            &app,
        )?
        .with_owner_intent(input.owner_intent);
        let view = if existing.is_some() {
            platform.resume_desktop_task(&context, input.now_ms)?
        } else {
            let approval = platform.execution_approval_proposal(
                seed.request.task_id,
                node_id,
                seed.execution_approval_event,
                seed.executable_sha256,
                seed.first.received_at_ms,
            )?;
            let approval_sha = platform.retain_execution_approval(&approval)?.sha256;
            platform.prepare_desktop_task(
                &context,
                &catalog,
                &DesktopWorkflowRequest {
                    workbench_id: seed.workbench_id,
                    task_id: seed.request.task_id,
                    node_id,
                    execution_host_id: input.chat.host_id.clone(),
                    source,
                    expected_snapshot_sha256: catalog
                        .current_snapshot()?
                        .ok_or(NativeChatSessionError::Binding)?
                        .snapshot_sha256,
                    approval,
                    approval_evidence_sha256: approval_sha,
                    created_at_ms: seed.first.received_at_ms,
                },
            )?
        };
        let lease = match platform
            .memory()
            .worker_lease_head(seed.request.task_id, WorkerLane::Background)
        {
            Ok(head) => head,
            Err(MemoryStoreError::NotFound) => execute_worker_episode(
                &mut platform,
                &context,
                None,
                None,
                executable_sha256,
                host_boot_sha256,
                input.now_ms,
                &[],
                &chat_root,
            )?,
            Err(error) => return Err(error.into()),
        };
        let lease = if lease.last_checkpoint_id.is_none() && lease.generation > 1 {
            recover_episode_checkpoint(&mut platform, &context, &chat_root, &lease)?
        } else {
            lease
        };
        if lease.last_checkpoint_id.is_none() {
            let capsule = platform.save_capsule(&CapsuleDraft {
                capsule_id: seed.capsule_id,
                scope: ContextScope {
                    owner_id: scope.owner_id,
                    profile_id: Some(input.logical_profile_id),
                    project_id: input.chat.target.source_project_id(),
                    conversation_id: Some(input.chat.conversation_id),
                },
                conversation_id: input.chat.conversation_id,
                task_state: ActiveTaskState {
                    task_id: scope.task_id,
                    goal_id: active.goal.goal_id,
                    immutable_goal: active.goal.immutable_objective,
                    active_plan_id: scope.plan_id,
                    plan_revision: scope.plan_revision,
                    accepted_steps: vec![],
                    pending_steps: vec![],
                    workspace_revision: view.receipt.workspace_revision.clone(),
                    important_files: vec![],
                    evidence: vec![],
                    failed_checks: vec![],
                    unresolved_actions: vec![],
                    open_drafts: vec![],
                    background_processes: vec![],
                    remaining_budgets: BTreeMap::from([(
                        "attempts".into(),
                        seed.remaining_attempts,
                    )]),
                },
                expected_previous_capsule: None,
                expected_previous_workspace_revision: None,
                created_at_ms: seed.first.received_at_ms,
            })?;
            platform.commit_worker_checkpoint(&WorkerCheckpointCommit {
                event_id: seed.checkpoint_event_id,
                checkpoint: WorkerCheckpointDraft {
                    checkpoint_id: seed.checkpoint_id,
                    lease_id: lease.lease_id,
                    worker_id: lease.worker_id,
                    task_id: scope.task_id,
                    lane: WorkerLane::Background,
                    generation: lease.generation,
                    expected_transition_count: lease.transition_count,
                    plan_id: scope.plan_id,
                    plan_revision: scope.plan_revision,
                    plan_integrity_sha256: scope.plan_integrity_sha256,
                    capsule_id: capsule.capsule_id,
                    capsule_integrity_sha256: capsule.integrity_sha256,
                    expected_previous_checkpoint_id: None,
                    expected_previous_checkpoint_sha256: None,
                    current_action_attempt_id: None,
                    open_external_handles: vec![],
                    remaining_budgets: BTreeMap::from([(
                        "attempts".into(),
                        seed.remaining_attempts,
                    )]),
                    created_at_ms: input.now_ms,
                },
            })?;
        }
        let head = platform
            .memory()
            .worker_lease_head(scope.task_id, WorkerLane::Background)?;
        let cp = head
            .last_checkpoint_id
            .map(|id| platform.memory().worker_checkpoint_record(id))
            .transpose()?;
        let registration = platform.memory().worker_registration(head.worker_id)?;
        let readiness = if registration.host_boot_sha256 != host_boot_sha256
            || registration.executable_sha256 != executable_sha256
        {
            NativeLeaseReadiness::Reconciliation{lease:head,checkpoint:cp,reason:"Actual host boot or executable changed; reconcile retained effects before worker takeover".into()}
        } else if head.status != WorkerLeaseStatus::Active || input.now_ms >= head.expires_at_ms {
            NativeLeaseReadiness::Reconciliation{lease:head,checkpoint:cp,reason:"Existing bounded worker episode requires exact reconciliation/takeover, not a new owner task".into()}
        } else {
            NativeLeaseReadiness::Ready {
                lease: head,
                checkpoint: cp.ok_or(NativeChatSessionError::Binding)?,
            }
        };
        let initial_continuation_evidence_sha256 = platform
            .evidence()
            .put_bytes(seed.first.text.as_bytes())?
            .sha256;
        Ok(Self {
            platform,
            catalog,
            context,
            intake,
            lease: readiness,
            logical_profile_id: input.logical_profile_id,
            initial_continuation: seed.first.text,
            initial_continuation_evidence_sha256,
            selected_profile: input.selected_profile.clone(),
            behavior_profile: input.behavior_profile.clone(),
            owner_access: input.owner_access,
        })
    }
    /// Reconcile the exact old resource episode using already observed retained
    /// evidence. Core verifies every handle/outcome; this does not infer success,
    /// replay inference, change task identity, or create another owner message.
    pub fn reconcile_worker_episode(
        &mut self,
        expected_lease: WorkerLeaseId,
        host: NativeHostObservation<'_>,
        reconciliation: &[ExternalHandleReconciliation],
        now_ms: i64,
    ) -> Result<NativeLeaseReadiness> {
        if host.execution_host_id != self.context.host_id()
            || host.boot_observation.is_empty()
            || host.boot_observation.len() > 65536
            || now_ms < 0
        {
            return Err(NativeChatSessionError::Binding);
        }
        let head = self
            .platform
            .memory()
            .worker_lease_head(self.context.session().task_id, WorkerLane::Background)?;
        if head.lease_id != expected_lease {
            return Err(NativeChatSessionError::Binding);
        }
        let checkpoint = head
            .last_checkpoint_id
            .map(|id| self.platform.memory().worker_checkpoint_record(id))
            .transpose()?;
        let sessions = CumulativeAgentSessionStore::open(
            self.platform
                .layout()
                .agent_workflows
                .join("agent-sessions"),
        )?;
        // Completed responses have already passed through their original
        // gateway above. A queued request which never dispatched needs only
        // exact cancellation, not inference replay or a permanently stuck UI.
        self.platform.recover_desktop_undispatched_handoff(&self.context, now_ms)?;
        if sessions
            .load(self.platform.evidence(), self.context.session())?
            .is_some_and(|r| r.record.pending_turn.is_some())
        {
            let state=NativeLeaseReadiness::Reconciliation{lease:head,checkpoint,reason:"Reconcile the exact retained pending model turn through the original session gateway before changing its resource owner".into()};
            self.lease = state.clone();
            return Ok(state);
        }
        let exe = current_executable_digest()?;
        let boot = self
            .platform
            .evidence()
            .put_bytes(host.boot_observation)?
            .sha256;
        let lease = execute_worker_episode(
            &mut self.platform,
            &self.context,
            Some(&head),
            checkpoint.as_ref(),
            exe,
            boot,
            now_ms,
            reconciliation,
            self.context.paths().root(),
        ).map_err(|e|io::Error::other(format!("Resource-episode reconciliation for [{}] failed: {}. No command was replayed; retained task/evidence were preserved",
            checkpoint.as_ref().map(|c|c.open_external_handles.iter().take(8).map(|h|h.chars().take(96).collect::<String>()).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
            e.to_string().chars().take(768).collect::<String>())))?;
        let checkpoint = self.platform.memory().worker_checkpoint_record(
            lease
                .last_checkpoint_id
                .ok_or(NativeChatSessionError::Binding)?,
        )?;
        let state = NativeLeaseReadiness::Ready { lease, checkpoint };
        self.lease = state.clone();
        Ok(state)
    }
    /// Renew the existing bounded resource episode; never changes task/turn IDs,
    /// the episode hard limit, model allocation, or owner task lifetime.
    pub fn renew_worker(&mut self, now_ms: i64) -> Result<NativeLeaseReadiness> {
        let head = self
            .platform
            .memory()
            .worker_lease_head(self.context.session().task_id, WorkerLane::Background)?;
        let cp = head
            .last_checkpoint_id
            .map(|id| self.platform.memory().worker_checkpoint_record(id))
            .transpose()?;
        let expires = now_ms
            .saturating_add(LEASE_MS)
            .min(head.hard_deadline_at_ms);
        if head.status != WorkerLeaseStatus::Active || now_ms >= head.expires_at_ms {
            return Ok(NativeLeaseReadiness::Reconciliation{lease:head,checkpoint:cp,reason:"Reconcile and roll over the resource episode using existing lease APIs; owner task remains intact".into()});
        }
        if expires <= head.expires_at_ms {
            let ready = NativeLeaseReadiness::Ready {
                lease: head,
                checkpoint: cp.ok_or(NativeChatSessionError::Binding)?,
            };
            self.lease = ready.clone();
            return Ok(ready);
        }
        self.platform.renew_worker_lease(&WorkerLeaseRenewal {
            event_id: EventId::new(),
            lease_id: head.lease_id,
            worker_id: head.worker_id,
            task_id: head.task_id,
            lane: head.lane,
            generation: head.generation,
            expected_transition_count: head.transition_count,
            occurred_at_ms: now_ms,
            expires_at_ms: expires,
        })?;
        let lease = self
            .platform
            .memory()
            .worker_lease_head(head.task_id, head.lane)?;
        let ready = NativeLeaseReadiness::Ready {
            lease,
            checkpoint: cp.ok_or(NativeChatSessionError::Binding)?,
        };
        self.lease = ready.clone();
        Ok(ready)
    }
}
/// Streaming identity proof has bounded memory regardless of debug/release
/// executable size. Keep the opened object's kernel identity/change stamps
/// through hashing; never report a digest for concurrently changed bytes.
fn hash_open_executable(file: &mut File) -> Result<Sha256Digest> {
    use sha2::{Digest, Sha256};
    let before = local_ai_host::filesystem::file_state(file)?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        total = total
            .checked_add(count as u64)
            .ok_or(NativeChatSessionError::Binding)?;
    }
    if before != local_ai_host::filesystem::file_state(file)?
        || u64::try_from(before.size).ok() != Some(total)
    {
        return Err(NativeChatSessionError::Binding);
    }
    Ok(Sha256Digest::from_bytes(hash.finalize().into()))
}
fn measure_current_executable() -> Result<Sha256Digest> {
    hash_open_executable(&mut File::open(std::env::current_exe()?)?)
}
fn current_executable_digest() -> Result<Sha256Digest> {
    #[cfg(test)]
    {
        // The running test artifact is immutable for this process; retain its
        // actually measured digest once rather than allocating/hashing it per
        // synthetic chat. Production always measures its opened current image.
        static ACTUAL: std::sync::OnceLock<Sha256Digest> = std::sync::OnceLock::new();
        Ok(*ACTUAL.get_or_init(|| {
            measure_current_executable().expect("actual immutable test executable identity")
        }))
    }
    #[cfg(not(test))]
    {
        measure_current_executable()
    }
}

fn validate_input(i: &NativeChatOpenRequest<'_>) -> Result<()> {
    if i.chat.state != RecordState::Active
        || i.chat.host_id != i.host.execution_host_id
        || i.host.boot_observation.is_empty()
        || i.host.boot_observation.len() > 65536
        || i.now_ms < 0
        || i.observed_at.is_empty()
        || !i.logical_profile_id.is_v7()
        || i.remaining_attempts == 0
    {
        return Err(NativeChatSessionError::Binding);
    }
    let supported = AgentWorkflowManager::supported_workbench_capabilities()
        .collect::<std::collections::BTreeSet<_>>();
    if i.approved_capabilities.is_empty()
        || i.approved_capabilities
            .iter()
            .any(|name| !supported.contains(name.as_str()))
    {
        return Err(NativeChatSessionError::Binding);
    }
    if let Some(binding) = &i.chat.core_binding {
        if binding.conversation_id != i.chat.conversation_id
            || binding.source_project_id != i.chat.target.source_project_id()
        {
            return Err(NativeChatSessionError::Binding);
        }
    }
    if let Some(m) = &i.chat.model {
        if m.profile_id != i.selected_profile.id
            || m.manifest_sha256
                .is_some_and(|h| h != i.selected_profile.manifest_sha256)
        {
            return Err(NativeChatSessionError::Binding);
        }
    }
    if i.chat
        .preferences
        .as_ref()
        .and_then(|p| p.access)
        .is_some_and(|a| a != i.owner_access)
    {
        return Err(NativeChatSessionError::Binding);
    }
    if i.chat.target.root().canonicalize()? != i.chat.target.root() {
        return Err(NativeChatSessionError::Binding);
    }
    for p in [i.selected_profile, i.behavior_profile] {
        if Sha256Digest::hash(&fs::read(&p.manifest_path)?) != p.manifest_sha256 {
            return Err(NativeChatSessionError::Binding);
        }
    }
    Ok(())
}
fn validate_seed(s: &Bootstrap, i: &NativeChatOpenRequest<'_>) -> Result<()> {
    if let Some(session) = i
        .chat
        .core_binding
        .as_ref()
        .and_then(|b| b.session.as_ref())
    {
        if session.owner_id != s.request.approval.owner_id
            || session.task_id != s.request.task_id
            || session.workbench_id != s.workbench_id
        {
            return Err(NativeChatSessionError::Binding);
        }
    }
    if s.request.proposal.nodes.len() != 1
        || s.request.proposal.nodes[0].capability_requirements != i.approved_capabilities
    {
        return Err(NativeChatSessionError::Binding);
    }
    if s.version != 1
        || s.chat_id != i.chat.id
        || s.conversation_id != i.chat.conversation_id
        || s.host_id != i.chat.host_id
        || s.agent_id != i.chat.agent_id
        || s.target != i.chat.target
        || s.request.profile_id != Some(i.logical_profile_id)
        || i.first_message.is_some_and(|m| m != &s.first)
    {
        return Err(NativeChatSessionError::Binding);
    }
    Ok(())
}
fn make_bootstrap(
    p: &CumulativePlatform,
    i: &NativeChatOpenRequest<'_>,
    exe: Sha256Digest,
    boot: Sha256Digest,
) -> Result<Bootstrap> {
    let first = i
        .first_message
        .ok_or(NativeChatSessionError::MissingFirstMessage)?
        .clone();
    if uuid::Uuid::parse_str(&first.request_id)
        .map_err(|_| NativeChatSessionError::Binding)?
        .to_string()
        != first.request_id
        || first.text.trim().is_empty()
        || first.received_at_ms < 0
        || first.received_at_ms > i.now_ms
    {
        return Err(NativeChatSessionError::Binding);
    }
    // Core goal/node metadata requires edge-normalized text. This is only a
    // derived label: retain the exact owner prompt/approval/continuation bytes.
    let metadata_objective = first.text.trim().to_owned();
    let node = PlanNodeId::new();
    let proposal=AgentGoalPlanProposal{immutable_objective:metadata_objective.clone(),success_criteria:vec!["Respond to the owner's current request using the complete connected platform.".into()],constraints:vec![],non_goals:vec![],plan_reason:"Retain ordinary chat work state; optional model-facing durable goals remain separately owner-authorized.".into(),nodes:vec![AgentPlanNodeProposal{label:"owner-request".into(),parent_label:None,dependency_labels:vec![],kind:PlanNodeKind::Task,objective:metadata_objective,editable_scope:vec![".".into()],expected_artifacts:vec![],verification_keys:vec!["owner-request-result".into()],capability_requirements:i.approved_capabilities.to_vec(),tool_focus:Some(PlanToolFocus{preferred_tools:if i.approved_capabilities.iter().any(|name|name=="process.run"){vec!["file.read".into(),"process.run".into()]}else{vec!["file.read".into()]},allow_additional_tool_requests:true,reason:"Initial ordinary inspection tools; use the existing dynamic catalog for additional capabilities.".into()}),resource_requirements:vec!["cpu".into()]}]};
    let approval = AgentWorkflowManager::goal_plan_approval_proposal(
        p.owner_authority().owner_id,
        &first.text,
        &proposal,
        EventId::new(),
        exe,
        first.received_at_ms,
    )?;
    let approval_sha = p.retain_goal_plan_approval(&approval)?.sha256;
    let request = AgentGoalPlanStartRequest {
        conversation_id: i.chat.conversation_id,
        initial_branch_id: BranchId::new(),
        source_message_id: MessageId::new(),
        inbox_entry_id: InboxEntryId::new(),
        task_id: TaskId::new(),
        goal_id: GoalId::new(),
        plan_id: PlanId::new(),
        disposition_id: DispositionId::new(),
        plan_event_id: EventId::new(),
        profile_id: Some(i.logical_profile_id),
        project_id: i.chat.target.source_project_id(),
        owner_prompt: first.text.clone(),
        proposal,
        node_bindings: AgentPlanNodeBindings {
            by_label: BTreeMap::from([("owner-request".into(), node)]),
        },
        approval,
        approval_evidence_sha256: approval_sha,
        owner_iana_zone: first.owner_iana_zone.clone(),
        session_started_at_ms: first.received_at_ms,
        prompt_occurred_at_ms: first.received_at_ms,
    };
    AgentWorkflowManager::validate_goal_plan_start(&request, p.evidence())?;
    Ok(Bootstrap {
        version: 1,
        chat_id: i.chat.id.clone(),
        conversation_id: i.chat.conversation_id,
        host_id: i.chat.host_id.clone(),
        agent_id: i.chat.agent_id.clone(),
        target: i.chat.target.clone(),
        first,
        request,
        workbench_id: WorkbenchId::new(),
        grant_id: WorkspaceGrantId::new(),
        execution_approval_event: EventId::new(),
        capsule_id: CapsuleId::new(),
        checkpoint_id: CheckpointId::new(),
        checkpoint_event_id: EventId::new(),
        executable_sha256: exe,
        host_boot_sha256: boot,
        remaining_attempts: i.remaining_attempts,
        initial_observed_at: i.observed_at.into(),
    })
}
fn private_directory(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => private_fs::create_directory(p)?,
        Err(e) => return Err(e.into()),
    };
    let _root = Root::open(p)?;
    if !private_fs::is_owner_private(p)? {
        return Err(NativeChatSessionError::Binding);
    }
    Ok(())
}
fn lock(root: &Root) -> Result<File> {
    let file = match root.create_private_child("native-chat-bootstrap.lock", false) {
        Ok(f) => f,
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => {
            let (f, s) = root
                .open_read("native-chat-bootstrap.lock")
                .map_err(io::Error::other)?;
            if s.links != 1
                || !private_fs::is_owner_private(&root.path().join("native-chat-bootstrap.lock"))?
            {
                return Err(NativeChatSessionError::Binding);
            }
            f
        }
        Err(e) => return Err(io::Error::other(e).into()),
    };
    file.lock()?;
    Ok(file)
}
fn read_record(root: &Root) -> Result<Option<Bootstrap>> {
    read_named(root, RECORD)
}
fn read_named<T: serde::de::DeserializeOwned>(root: &Root, name: &str) -> Result<Option<T>> {
    let (mut f, s) = match root.open_read(name) {
        Ok(v) => v,
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io::Error::other(e).into()),
    };
    if s.links != 1 || !private_fs::is_owner_private(&root.path().join(name))? {
        return Err(NativeChatSessionError::Binding);
    }
    let mut b = vec![];
    (&mut f).take(MAX_RECORD + 1).read_to_end(&mut b)?;
    if b.len() as u64 > MAX_RECORD {
        return Err(NativeChatSessionError::Binding);
    }
    Ok(Some(serde_json::from_slice(&b)?))
}
fn publish(root: &Root, s: &Bootstrap) -> Result<()> {
    publish_named(root, RECORD, s)
}
fn publish_named<T: Serialize>(root: &Root, name: &str, s: &T) -> Result<()> {
    let bytes = serde_json::to_vec(s)?;
    if bytes.len() as u64 > MAX_RECORD {
        return Err(NativeChatSessionError::Binding);
    }
    let stage = format!(".native-bootstrap-{}.pending", uuid::Uuid::now_v7());
    let result = (|| {
        let mut f = root
            .create_private_child(&stage, false)
            .map_err(io::Error::other)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        root.rename_child_no_replace(&stage, name)
            .map_err(io::Error::other)?;
        private_fs::sync_directory(root.path())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = root.remove_child(&stage);
    }
    result
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerEpisode {
    version: u16,
    conversation_id: ConversationId,
    task_id: TaskId,
    previous_lease: Option<WorkerLeaseId>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    source_checkpoint_sha256: Option<Sha256Digest>,
    registration: WorkerRegistrationDraft,
    release: Option<WorkerLeaseRelease>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    handoff: Option<WorkerLeaseHandoff>,
    claim: WorkerLeaseClaim,
    checkpoint: Option<WorkerCheckpointCommit>,
}
fn validate_episode_handles(platform:&CumulativePlatform, context:&DesktopExecutionContext, checkpoint:Option<&WorkerCheckpoint>,
    reports:&[ExternalHandleReconciliation],at:i64,_prior:Option<&WorkerLeaseHead>)->Result<()> {
    let expected=checkpoint.map(|c|c.open_external_handles.iter().map(String::as_str).collect::<std::collections::BTreeSet<_>>()).unwrap_or_default();
    let actual=reports.iter().map(|r|r.handle.as_str()).collect::<std::collections::BTreeSet<_>>();
    if expected!=actual||reports.len()!=actual.len(){return Err(io::Error::other(format!(
        "Retained handles {} need exact reconciliation observations before resource-episode intent; nothing was replayed",
        expected.iter().take(8).map(|h|h.chars().take(96).collect::<String>()).collect::<Vec<_>>().join(", "))).into());}
    for report in reports {
        if report.outcome==ExternalHandleOutcome::Quarantined||report.observed_at_ms<0||report.observed_at_ms>at {
            return Err(io::Error::other(format!("Retained handle {} has ambiguous reconciliation evidence; nothing was replayed",report.handle.chars().take(96).collect::<String>())).into());
        }
        let proof=platform.evidence().verify(report.evidence_sha256).map_err(|e|io::Error::other(format!("Retained handle {} evidence is unavailable: {e}; nothing was replayed",report.handle.chars().take(96).collect::<String>())))?;
        let bytes=platform.evidence().read_verified(proof.sha256,proof.bytes,32*1024*1024).map_err(|e|io::Error::other(format!("Retained handle {} evidence changed: {e}; nothing was replayed",report.handle.chars().take(96).collect::<String>())))?;
        if let Ok(value)=serde_json::from_slice::<serde_json::Value>(&bytes) {
            if value["schema"]=="local-ai.native-worker-handle-observation.v1" && (
                value["execution_host_id"]!=context.host_id()||value["conversation_id"]!=json!(context.conversation_id())
                ||value["task_id"]!=json!(context.session().task_id)||value["workbench_id"]!=json!(context.session().workbench_id)
                ||value["checkpoint_sha256"]!=json!(checkpoint.map(|c|c.integrity_sha256))||value["handle"]!=report.handle
                ||value["observed_at_ms"]!=report.observed_at_ms||value["outcome"]!=json!(report.outcome)
                ||value["command_replayed"]!=false||value["process_stopped_by_recovery"]!=false) {
                return Err(io::Error::other(format!("Retained handle {} observation belongs to another exact task/checkpoint; nothing was replayed",report.handle.chars().take(96).collect::<String>())).into());
            }
        }


    }
    Ok(())
}
#[cfg(test)]
thread_local! {static INTERRUPT_EPISODE_AT:std::cell::Cell<Option<&'static str>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
fn interrupt_episode(at:&str)->Result<()> {
    if INTERRUPT_EPISODE_AT.with(|v|if v.get()==Some(at){v.set(None);true}else{false}) {return Err(io::Error::other(format!("Synthetic resource-episode interruption after {at}")).into());}
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn execute_worker_episode(
    platform: &mut CumulativePlatform,
    context: &DesktopExecutionContext,
    prior: Option<&WorkerLeaseHead>,
    checkpoint: Option<&WorkerCheckpoint>,
    exe: Sha256Digest,
    boot: Sha256Digest,
    now: i64,
    reconciliation: &[ExternalHandleReconciliation],
    chat_root: &Path,
) -> Result<WorkerLeaseHead> {
    // Coverage/evidence must be complete before retaining any new handoff intent.
    validate_episode_handles(platform,context,checkpoint,reconciliation,now,prior)?;
    let root = Root::open(chat_root)?;
    let label = prior.map_or_else(|| "initial".into(), |p| p.lease_id.to_string());
    let name = format!("native-chat-worker-{label}-{exe}-{boot}.json");
    let retained:Option<WorkerEpisode>=read_named(&root,&name)?;
    if let Some(record)=&retained {
        if checkpoint.is_some_and(|c|!c.open_external_handles.is_empty())&&record.source_checkpoint_sha256.is_none() {
            return Err(io::Error::other("Retained resource-episode intent has no exact source-checkpoint proof; it was preserved, not overwritten. Nothing was replayed").into());
        }
    }
    let record: WorkerEpisode = if let Some(record)=retained {record} else {
        let scope = context.session();
        let worker = WorkerId::new();
        let lease = WorkerLeaseId::new();
        let live_handoff=prior.is_some_and(|p|p.status==WorkerLeaseStatus::Active && now<p.expires_at_ms) && reconciliation.iter().any(|r|r.outcome==ExternalHandleOutcome::Adopted);
        let release=prior.filter(|p|!live_handoff && p.status==WorkerLeaseStatus::Active && now<p.expires_at_ms).map(|p|WorkerLeaseRelease{event_id:EventId::new(),lease_id:p.lease_id,worker_id:p.worker_id,task_id:p.task_id,lane:p.lane,generation:p.generation,expected_transition_count:p.transition_count,occurred_at_ms:now,reconciliation:reconciliation.to_vec(),rationale:"Exact native controller resource-episode handoff; owner task and saved work preserved".into()});
        let claim = WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: prior
                .filter(|p| !live_handoff && p.status == WorkerLeaseStatus::Active && release.is_none())
                .map(|_| EventId::new()),
            lease_id: lease,
            worker_id: worker,
            task_id: scope.task_id,
            lane: WorkerLane::Background,
            plan_id: scope.plan_id,
            plan_revision: scope.plan_revision,
            plan_integrity_sha256: scope.plan_integrity_sha256,
            expected_generation: prior.map_or(0, |p| p.generation),
            claimed_at_ms: now,
            expires_at_ms: now
                .checked_add(LEASE_MS)
                .ok_or(NativeChatSessionError::Binding)?,
            hard_deadline_at_ms: now
                .checked_add(HARD_EPISODE_MS)
                .ok_or(NativeChatSessionError::Binding)?,
            reconciliation: reconciliation.to_vec(),
        };
        let generation = prior
            .map_or(Some(1), |p| p.generation.checked_add(1))
            .ok_or(NativeChatSessionError::Binding)?;
        // Existing release/expiry followed by acquisition determines transition count.
        let acquisition_transition = prior
            .map_or(Some(1), |p| {
                p.transition_count
                    .checked_add(if live_handoff {
                        0
                    } else if p.status == WorkerLeaseStatus::Active {
                        2
                    } else {
                        1
                    })
            })
            .ok_or(NativeChatSessionError::Binding)?;
        let cp = checkpoint.map(|c| WorkerCheckpointCommit {
            event_id: EventId::new(),
            checkpoint: WorkerCheckpointDraft {
                checkpoint_id: CheckpointId::new(),
                lease_id: lease,
                worker_id: worker,
                task_id: scope.task_id,
                lane: WorkerLane::Background,
                generation,
                expected_transition_count: acquisition_transition,
                plan_id: scope.plan_id,
                plan_revision: scope.plan_revision,
                plan_integrity_sha256: scope.plan_integrity_sha256,
                capsule_id: c.capsule_id,
                capsule_integrity_sha256: c.capsule_integrity_sha256,
                expected_previous_checkpoint_id: None,
                expected_previous_checkpoint_sha256: None,
                current_action_attempt_id: None,
                open_external_handles: reconciliation
                    .iter()
                    .filter(|r| r.outcome == ExternalHandleOutcome::Adopted)
                    .map(|r| r.handle.clone())
                    .collect(),
                remaining_budgets: c.remaining_budgets.clone(),
                created_at_ms: now,
            },
        });
        let handoff=if live_handoff {Some(WorkerLeaseHandoff{previous:prior.ok_or(NativeChatSessionError::Binding)?.clone(),claim:claim.clone(),checkpoint:cp.as_ref().ok_or(NativeChatSessionError::Binding)?.checkpoint.clone()})}else{None};
        let record = WorkerEpisode {
            version: 1,
            conversation_id: context.conversation_id(),
            task_id: scope.task_id,
            previous_lease: prior.map(|p| p.lease_id),
            source_checkpoint_sha256: checkpoint.map(|c|c.integrity_sha256),
            handoff,
            registration: WorkerRegistrationDraft {
                worker_id: worker,
                controller_instance: format!("native-chat:{}", context.conversation_id()),
                executable_sha256: exe,
                host_boot_sha256: boot,
                registered_at_ms: now,
            },
            release,
            claim,
            checkpoint: cp,
        };
        publish_named(&root, &name, &record)?;
        record
    };
    if record.version != 1
        || record.conversation_id != context.conversation_id()
        || record.task_id != context.session().task_id
        || record.previous_lease != prior.map(|p| p.lease_id)
        || record.registration.executable_sha256 != exe
        || record.registration.host_boot_sha256 != boot
        || record.source_checkpoint_sha256.is_some_and(|sha|Some(sha)!=checkpoint.map(|c|c.integrity_sha256))
        || record.claim.task_id!=context.session().task_id||record.claim.lane!=WorkerLane::Background
        || record.claim.plan_id!=context.session().plan_id||record.claim.plan_revision!=context.session().plan_revision
        || record.claim.plan_integrity_sha256!=context.session().plan_integrity_sha256
        || record.claim.expected_generation!=prior.map_or(0,|p|p.generation)
        || record.claim.worker_id!=record.registration.worker_id
        || record.release.as_ref().is_some_and(|r|Some(r.lease_id)!=prior.map(|p|p.lease_id)
            ||r.task_id!=context.session().task_id||r.lane!=WorkerLane::Background
            ||Some(r.worker_id)!=prior.map(|p|p.worker_id)||r.generation!=record.claim.expected_generation
            ||r.reconciliation!=record.claim.reconciliation)
    {
        return Err(NativeChatSessionError::Binding);
    }
    // A retry uses the immutable intent's verified reports/timestamps, not a
    // newly observed receipt that would change the original claim identity.
    validate_episode_handles(platform,context,checkpoint,&record.claim.reconciliation,record.claim.claimed_at_ms,None)?;
    if record.release.is_some()&&record.claim.reconciliation.iter().any(|r|r.outcome==ExternalHandleOutcome::Adopted) {
        return Err(io::Error::other("Retained active-lease intent cannot release adopted running handles; nothing was replayed").into());
    }
    #[cfg(test)] interrupt_episode("intent")?;
    if let Some(handoff)=&record.handoff {
        if record.release.is_some() || handoff.claim!=record.claim || Some(&handoff.previous)!=prior
            || record.checkpoint.as_ref().map(|c|&c.checkpoint)!=Some(&handoff.checkpoint) {
            return Err(NativeChatSessionError::Binding);
        }
    }
    platform.register_worker(&record.registration)?;
    #[cfg(test)] interrupt_episode("registration")?;
    if let Some(handoff)=&record.handoff {
        let result=platform.handoff_worker_lease(handoff)?;
        #[cfg(test)] interrupt_episode("handoff")?;
        return Ok(result.lease_head);
    }
    if let Some(release) = &record.release {
        platform.release_worker_lease(release)?;
        #[cfg(test)] interrupt_episode("release")?;
    }
    platform.claim_worker_lease(&record.claim)?;
    #[cfg(test)] interrupt_episode("claim")?;
    #[cfg(test)]
    if record.checkpoint.is_some() && INTERRUPT_AFTER_CLAIM.with(|v| v.replace(false)) {
        return Err(io::Error::other(
            "Synthetic interruption after actual episode claim, before checkpoint commit",
        )
        .into());
    }
    if let Some(checkpoint) = &record.checkpoint {
        platform.commit_worker_checkpoint(checkpoint)?;
    }
    Ok(platform
        .memory()
        .worker_lease_head(context.session().task_id, WorkerLane::Background)?)
}
fn recover_episode_checkpoint(
    platform: &mut CumulativePlatform,
    context: &DesktopExecutionContext,
    chat_root: &Path,
    head: &WorkerLeaseHead,
) -> Result<WorkerLeaseHead> {
    let root = Root::open(chat_root)?;
    let mut found = None;
    for entry in fs::read_dir(chat_root)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("native-chat-worker-") || !name.ends_with(".json") {
            continue;
        }
        let Some(record): Option<WorkerEpisode> = read_named(&root, name)? else {
            continue;
        };
        if record.claim.lease_id != head.lease_id {
            continue;
        }
        if found.is_some()
            || record.conversation_id != context.conversation_id()
            || record.task_id != context.session().task_id
        {
            return Err(NativeChatSessionError::Binding);
        }
        found = Some(record);
    }
    let record = found.ok_or(NativeChatSessionError::Binding)?;
    let cp = record.checkpoint.ok_or(NativeChatSessionError::Binding)?;
    platform.commit_worker_checkpoint(&cp)?;
    Ok(platform
        .memory()
        .worker_lease_head(head.task_id, head.lane)?)
}

#[cfg(test)]
thread_local! {static INTERRUPT_AFTER_CLAIM:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_ui_registry::{NewChat, NewProject, OwnerUiRegistry, SelectTarget};
    const T: i64 = 1_800_000_000_000;
    const ISO: &str = "2027-01-15T08:00:00Z";
    struct Fixture {
        _temp: tempfile::TempDir,
        app: PathBuf,
        source: PathBuf,
        chat: ChatRecord,
        config: PlatformConfig,
        logical: ProfileId,
        model: NativeSelectedProfile,
        behavior: NativeSelectedProfile,
        first: NativeFirstOwnerMessage,
        boot: Vec<u8>,
        capabilities: Vec<String>,
    }
    impl Fixture {
        fn new(project: bool) -> Self {
            let temp = tempfile::tempdir().unwrap();
            let app = temp.path().join("app");
            let metadata = temp.path().join("metadata");
            let source = temp.path().join("owner source \u{03a9}");
            for p in [&app, &metadata, &source] {
                private_fs::create_directory(p).unwrap();
            }
            let app = app.canonicalize().unwrap();
            let source = source.canonicalize().unwrap();
            fs::write(source.join("owner.txt"), b"owner bytes remain\n").unwrap();
            let mut registry = OwnerUiRegistry::open(&metadata, &app, "H1").unwrap();
            let target = if project {
                let p = registry
                    .create_project(NewProject {
                        id: "owner-project".into(),
                        host_id: "H1".into(),
                        name: "Owner actual folder".into(),
                        root: source.clone(),
                        source_project_id: None,
                    })
                    .unwrap();
                SelectTarget::Project(p.id)
            } else {
                SelectTarget::General(source.clone())
            };
            let chat = registry
                .create_chat(NewChat {
                    id: uuid::Uuid::new_v4().to_string(),
                    name: "Native ordinary bootstrap fixture".into(),
                    host_id: "H1".into(),
                    agent_id: "D1".into(),
                    target,
                    conversation_id: None,
                    model: None,
                    created_ms: T,
                })
                .unwrap();
            let profiles = temp.path().join("profiles");
            fs::create_dir(&profiles).unwrap();
            let mp = profiles.join("model.json");
            let bp = profiles.join("behavior.json");
            fs::write(
                &mp,
                b"{\"scope\":\"synthetic metadata only, no model invoked\"}",
            )
            .unwrap();
            fs::write(
                &bp,
                b"{\"scope\":\"synthetic selection only; presentation assembly not invoked\"}",
            )
            .unwrap();
            let model = NativeSelectedProfile {
                id: "fixture-no-model".into(),
                manifest_sha256: Sha256Digest::hash(&fs::read(&mp).unwrap()),
                manifest_path: mp,
            };
            let behavior = NativeSelectedProfile {
                id: "fixture-behavior-reference".into(),
                manifest_sha256: Sha256Digest::hash(&fs::read(&bp).unwrap()),
                manifest_path: bp,
            };
            let config = PlatformConfig {
                format_version: 1,
                operation: OperationConfig {
                    offline_by_default: true,
                    automatic_cloud_fallback: false,
                },
                state: StateConfig {
                    directory: app.clone(),
                },
                controller: ControllerConfig {
                    sqlite_busy_timeout_ms: 5000,
                    max_event_json_bytes: 1024 * 1024,
                    max_evidence_bytes: 1024 * 1024 * 1024,
                },
            };
            let first = NativeFirstOwnerMessage {
                request_id: uuid::Uuid::new_v4().to_string(),
                text: "Explain the selected project without changing its owner files.".into(),
                received_at_ms: T,
                owner_iana_zone: "America/Phoenix".into(),
                durable_authorized: false,
            };
            let boot = local_ai_host::boot_identity::current_boot_identity()
                .unwrap()
                .evidence_bytes();
            Self {
                _temp: temp,
                app,
                source,
                chat,
                config,
                logical: ProfileId::new(),
                model,
                behavior,
                first,
                boot,
                capabilities: AgentWorkflowManager::supported_workbench_capabilities()
                    .map(str::to_owned)
                    .collect(),
            }
        }
        fn open(&self, first: bool, now: i64) -> Result<NativeChatSession> {
            self.open_chat(&self.chat, first.then_some(&self.first), now)
        }
        fn open_chat(
            &self,
            chat: &ChatRecord,
            first: Option<&NativeFirstOwnerMessage>,
            now: i64,
        ) -> Result<NativeChatSession> {
            NativeChatSession::open(NativeChatOpenRequest {
                desktop_state_root: &self.app,
                chat,
                config_template: &self.config,
                logical_profile_id: self.logical,
                selected_profile: &self.model,
                behavior_profile: &self.behavior,
                owner_access: OwnerAccessMode::Full,
                owner_intent: DesktopOwnerIntent::Ordinary,
                first_message: first,
                host: NativeHostObservation {
                    execution_host_id: "H1",
                    boot_observation: &self.boot,
                },
                now_ms: now,
                observed_at: ISO,
                remaining_attempts: u64::MAX,
                approved_capabilities: &self.capabilities,
            })
        }
        fn source_unchanged(&self) {
            assert_eq!(
                fs::read(self.source.join("owner.txt")).unwrap(),
                b"owner bytes remain\n"
            );
            assert_eq!(fs::read_dir(&self.source).unwrap().count(), 1);
            assert!(!self.source.join("TASK.md").exists());
        }
    }
    fn messages(s: &NativeChatSession) -> i64 {
        let db = rusqlite::Connection::open_with_flags(
            &s.platform.layout().memory,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap()
    }
    fn ready(s: &NativeChatSession) -> (&WorkerLeaseHead, &WorkerCheckpoint) {
        match &s.lease {
            NativeLeaseReadiness::Ready { lease, checkpoint } => (lease, checkpoint),
            x => panic!("Expected actual ready worker: {x:?}"),
        }
    }
    #[test]
    fn metadata_only_chat_does_not_create_core_or_goal_without_first_owner_message() {
        let f = Fixture::new(false);
        let chat = f
            .app
            .join("tool-runtime/chats")
            .join(f.chat.conversation_id.to_string());
        assert!(matches!(
            f.open(false, T),
            Err(NativeChatSessionError::MissingFirstMessage)
        ));
        assert!(!chat.join("core").exists());
        f.source_unchanged();
    }
    #[test]
    fn project_and_general_restart_preserve_exact_first_message_task_capsule_and_shared_files() {
        for project in [true, false] {
            let f = Fixture::new(project);
            let s = f.open(true, T + 10).unwrap();
            let scope = s.context.session().clone();
            let intake = s.intake.clone();
            let cp = ready(&s).1.clone();
            assert_eq!(messages(&s), 1);
            assert!(s.context.uses_owned_chat_core());
            assert_eq!(s.context.target().root(), f.source);
            assert_eq!(scope.owner_id, s.platform.owner_authority().owner_id);
            assert!(
                !s.platform
                    .layout()
                    .agent_workflows
                    .join("goal-control.db")
                    .exists()
            );
            assert_eq!(s.context.owner_intent(), Some(DesktopOwnerIntent::Ordinary));
            drop(s);
            let reopened = f.open(false, T + 100).unwrap();
            assert_eq!(reopened.context.session(), &scope);
            assert_eq!(reopened.intake, intake);
            assert_eq!(ready(&reopened).1.integrity_sha256, cp.integrity_sha256);
            assert_eq!(messages(&reopened), 1);
            f.source_unchanged();
        }
    }
    #[test]
    fn changed_first_request_or_host_cannot_reinterpret_existing_chat() {
        let f = Fixture::new(false);
        let s = f.open(true, T + 10).unwrap();
        drop(s);
        let mut changed = f.first.clone();
        changed.text.push_str(" altered");
        assert!(matches!(
            f.open_chat(&f.chat, Some(&changed), T + 20),
            Err(NativeChatSessionError::Binding)
        ));
        let mut chat = f.chat.clone();
        chat.host_id = "H2".into();
        assert!(matches!(
            f.open_chat(&chat, None, T + 20),
            Err(NativeChatSessionError::Binding)
        ));
        let s = f.open(false, T + 30).unwrap();
        assert_eq!(messages(&s), 1);
        f.source_unchanged();
    }
    #[test]
    fn renewal_changes_only_the_resource_episode_and_preserves_owner_work() {
        let f = Fixture::new(false);
        let mut s = f.open(true, T + 10).unwrap();
        let (head, cp) = ready(&s);
        let head = head.clone();
        let cp = cp.clone();
        let renewed = s.renew_worker(T + 15 * 60 * 1000).unwrap();
        let NativeLeaseReadiness::Ready { lease, checkpoint } = renewed else {
            panic!("valid episode renew")
        };
        assert_eq!(lease.lease_id, head.lease_id);
        assert_eq!(lease.hard_deadline_at_ms, head.hard_deadline_at_ms);
        assert!(lease.expires_at_ms > head.expires_at_ms);
        assert_eq!(checkpoint.integrity_sha256, cp.integrity_sha256);
        assert_eq!(messages(&s), 1);
        f.source_unchanged();
    }
    #[test]
    fn expired_episode_takeover_preserves_task_capsule_and_resumes_without_replaying_owner_message()
    {
        let f = Fixture::new(false);
        let s = f.open(true, T + 10).unwrap();
        let old_head = ready(&s).0.clone();
        let old_cp = ready(&s).1.clone();
        let task = s.context.session().task_id;
        drop(s);
        let now = T + 31 * 60 * 1000;
        let mut s = f.open(false, now).unwrap();
        assert!(matches!(
            &s.lease,
            NativeLeaseReadiness::Reconciliation { .. }
        ));
        let state = s
            .reconcile_worker_episode(
                old_head.lease_id,
                NativeHostObservation {
                    execution_host_id: "H1",
                    boot_observation: &f.boot,
                },
                &[],
                now,
            )
            .unwrap();
        let NativeLeaseReadiness::Ready { lease, checkpoint } = state else {
            panic!("reconciled empty-handle episode")
        };
        assert_eq!(lease.generation, old_head.generation + 1);
        assert_ne!(lease.lease_id, old_head.lease_id);
        assert_eq!(checkpoint.capsule_id, old_cp.capsule_id);
        assert_eq!(
            checkpoint.capsule_integrity_sha256,
            old_cp.capsule_integrity_sha256
        );
        assert_eq!(s.context.session().task_id, task);
        assert_eq!(messages(&s), 1);
        drop(s);
        let resumed = f.open(false, now + 1).unwrap();
        assert_eq!(ready(&resumed).0.lease_id, lease.lease_id);
        assert_eq!(messages(&resumed), 1);
        f.source_unchanged();
    }
    #[test]
    fn interruption_after_takeover_claim_recovers_the_retained_checkpoint_without_resetting_notes()
    {
        let f = Fixture::new(false);
        let s = f.open(true, T + 10).unwrap();
        let old = ready(&s).0.clone();
        let capsule = ready(&s).1.capsule_integrity_sha256;
        drop(s);
        let now = T + 31 * 60 * 1000;
        let mut s = f.open(false, now).unwrap();
        INTERRUPT_AFTER_CLAIM.with(|v| v.set(true));
        assert!(
            s.reconcile_worker_episode(
                old.lease_id,
                NativeHostObservation {
                    execution_host_id: "H1",
                    boot_observation: &f.boot
                },
                &[],
                now
            )
            .is_err()
        );
        let new = s
            .platform
            .memory()
            .worker_lease_head(s.context.session().task_id, WorkerLane::Background)
            .unwrap();
        assert_eq!(new.generation, old.generation + 1);
        assert!(new.last_checkpoint_id.is_none());
        drop(s);
        let recovered = f.open(false, now + 1).unwrap();
        assert_eq!(ready(&recovered).0.lease_id, new.lease_id);
        assert_eq!(ready(&recovered).1.capsule_integrity_sha256, capsule);
        assert_eq!(messages(&recovered), 1);
        f.source_unchanged();
    }
    #[test]
    fn retained_core_binding_without_bootstrap_requires_recovery_and_never_mints_a_new_task() {
        let f = Fixture::new(false);
        let session = f.open(true, T + 10).unwrap();
        let actual_scope = session.context.session().clone();
        let core = session.platform.layout().memory.clone();
        let root = session.context.paths().root().to_path_buf();
        let mut chat = f.chat.clone();
        chat.core_binding = Some(crate::owner_ui_registry::CoreBinding {
            conversation_id: chat.conversation_id,
            source_project_id: chat.target.source_project_id(),
            session: Some(actual_scope),
        });
        drop(session);
        // Synthetic migration/failure fixture: Core and owner-intake stay intact,
        // only the new helper's optional bootstrap metadata is absent.
        fs::remove_file(root.join(RECORD)).unwrap();
        assert!(matches!(
            f.open_chat(&chat, Some(&f.first), T + 20),
            Err(NativeChatSessionError::ExistingCoreRecovery)
        ));
        assert!(!root.join(RECORD).exists());
        let db =
            rusqlite::Connection::open_with_flags(core, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM durable_goals", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        f.source_unchanged();
    }
    #[test]
    fn metadata_and_actual_core_session_must_agree_on_conversation_project_task_and_workbench() {
        let f = Fixture::new(true);
        let session = f.open(true, T + 10).unwrap();
        let actual = session.context.session().clone();
        drop(session);
        let mut chat = f.chat.clone();
        chat.core_binding = Some(crate::owner_ui_registry::CoreBinding {
            conversation_id: chat.conversation_id,
            source_project_id: chat.target.source_project_id(),
            session: Some(actual.clone()),
        });
        let good = f.open_chat(&chat, None, T + 20).unwrap();
        assert_eq!(messages(&good), 1);
        drop(good);
        for field in ["conversation", "project", "task", "workbench"] {
            let mut changed = chat.clone();
            let binding = changed.core_binding.as_mut().unwrap();
            match field {
                "conversation" => binding.conversation_id = ConversationId::new(),
                "project" => binding.source_project_id = Some(ProjectId::new()),
                "task" => binding.session.as_mut().unwrap().task_id = TaskId::new(),
                "workbench" => binding.session.as_mut().unwrap().workbench_id = WorkbenchId::new(),
                _ => unreachable!(),
            }
            assert!(
                matches!(
                    f.open_chat(&changed, None, T + 30),
                    Err(NativeChatSessionError::Binding)
                ),
                "{field}"
            );
        }
        let good = f.open_chat(&chat, None, T + 40).unwrap();
        assert_eq!(messages(&good), 1);
        assert_eq!(good.context.session().task_id, actual.task_id);
        f.source_unchanged();
    }

    #[test]
    fn streaming_executable_digest_matches_known_bytes_without_whole_file_allocation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.bin");
        fs::write(&path, b"abc").unwrap();
        let mut file = File::open(path).unwrap();
        assert_eq!(
            hash_open_executable(&mut file).unwrap().to_string(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn renewing_an_already_current_episode_is_a_read_only_ready_result() {
        let f = Fixture::new(false);
        let mut session = f.open(true, T + 10).unwrap();
        let before = ready(&session).0.clone();
        let state = session.renew_worker(T + 10).unwrap();
        let NativeLeaseReadiness::Ready { lease, .. } = state else {
            panic!("healthy current lease needs no handoff")
        };
        assert_eq!(before.integrity_sha256, lease.integrity_sha256);
        assert_eq!(before.transition_count, lease.transition_count);
        assert_eq!(messages(&session), 1);
        f.source_unchanged();
    }
    fn actual_grants(session: &NativeChatSession) -> std::collections::BTreeSet<String> {
        let binding = session
            .platform
            .agent_workflows()
            .recover_desktop_tool_binding(
                session.platform.memory(),
                session.platform.evidence(),
                Some(session.platform.workspace_grants()),
                session.context.session().workbench_id,
                session.context.host_id(),
            )
            .unwrap();
        binding
            .access()
            .grants()
            .iter()
            .map(|g| g.name.as_str().to_owned())
            .collect()
    }
    #[test]
    fn exact_full_inventory_and_selected_subset_reach_original_workbench_grants() {
        let f = Fixture::new(false);
        let session = f.open(true, T + 10).unwrap();
        let expected = AgentWorkflowManager::supported_workbench_capabilities()
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actual_grants(&session), expected);
        assert!(expected.contains("document.office.candidate"));
        assert!(expected.contains("credential.generate"));
        assert!(expected.contains("terminal.session.start"));
        let active = session
            .platform
            .memory()
            .active_goal_plan(session.context.session().task_id)
            .unwrap();
        assert_eq!(active.plan.nodes[0].capability_requirements, f.capabilities);
        assert!(
            active.plan.nodes[0]
                .tool_focus
                .as_ref()
                .unwrap()
                .preferred_tools
                .len()
                <= 3
        );
        let mut subset = Fixture::new(false);
        subset.capabilities = vec!["file.read".into(), "file.write".into()];
        let session = subset.open(true, T + 10).unwrap();
        assert_eq!(
            actual_grants(&session),
            std::collections::BTreeSet::from(["file.read".into(), "file.write".into()])
        );
        f.source_unchanged();
        subset.source_unchanged();
    }
    #[test]
    fn unknown_or_changed_capability_selection_has_no_new_owner_task_effects() {
        let mut bad = Fixture::new(false);
        bad.capabilities.push("made.up.unapproved.tool".into());
        assert!(matches!(
            bad.open(true, T + 10),
            Err(NativeChatSessionError::Binding)
        ));
        assert!(
            !bad.app
                .join("tool-runtime/chats")
                .join(bad.chat.conversation_id.to_string())
                .join("core")
                .exists()
        );
        let mut f = Fixture::new(false);
        let session = f.open(true, T + 10).unwrap();
        let original = session.context.session().task_id;
        drop(session);
        f.capabilities = vec!["file.read".into()];
        assert!(matches!(
            f.open(false, T + 20),
            Err(NativeChatSessionError::Binding)
        ));
        f.capabilities = AgentWorkflowManager::supported_workbench_capabilities()
            .map(str::to_owned)
            .collect();
        let session = f.open(false, T + 30).unwrap();
        assert_eq!(messages(&session), 1);
        assert_eq!(session.context.session().task_id, original);
        f.source_unchanged();
    }
    #[test]
    fn accepted_long_owner_request_keeps_every_byte_and_requirement_across_resume() {
        let mut fixture=Fixture::new(true);
        fixture.first.text=format!("{}\nFINAL REQUIREMENT: retain this exact ending Ω.","Ω".repeat(15000));
        let raw=fixture.first.text.clone();
        assert!(raw.len()>16*1024 && raw.len()<=32000);
        let session=fixture.open(true,T+10).expect("Every UI-accepted owner request must initialize the real Core task");
        let task=session.context.session().task_id;
        let seed=read_record(&Root::open(session.context.paths().root()).unwrap()).unwrap().unwrap();
        assert_eq!(seed.first.text,raw);
        assert_eq!(seed.request.owner_prompt,raw);
        assert_eq!(seed.request.proposal.immutable_objective,raw);
        assert_eq!(seed.request.proposal.nodes[0].objective,raw);
        assert_eq!(session.platform.memory().active_goal_plan(task).unwrap().goal.immutable_objective,raw);
        assert_eq!(session.platform.memory().message(seed.request.source_message_id).unwrap().content,raw);
        drop(session);
        let resumed=fixture.open(false,T+20).unwrap();
        assert_eq!(resumed.context.session().task_id,task);
        assert_eq!(resumed.platform.memory().active_goal_plan(task).unwrap().goal.immutable_objective,raw);
        assert_eq!(messages(&resumed),1,"resume cannot duplicate the long initial prompt");
    }
    #[test]
    fn multiline_owner_whitespace_is_normalized_only_in_metadata_and_raw_prompt_survives_restart() {
        for project in [true, false] {
            let mut fixture = Fixture::new(project);
            fixture.first.text="\u{2003}\t\r\n# Owner request\r\n\r\nBuild the complete ledger.\r\n- Keep every original requirement.\r\n- Preserve Unicode: \u{03a9}.\r\n\t  \r\n\u{2002}".into();
            let raw = fixture.first.text.clone();
            let expected = raw.trim();
            let session = fixture.open(true, T + 10).unwrap();
            let context = session.context.session().clone();
            let intake = session.intake.clone();
            let checkpoint = ready(&session).1.clone();
            let root = Root::open(session.context.paths().root()).unwrap();
            let seed = read_record(&root).unwrap().unwrap();
            let original_bootstrap = std::fs::read(root.path().join(RECORD)).unwrap();
            assert_eq!(seed.first.text, raw);
            assert_eq!(seed.request.owner_prompt, raw);
            assert_eq!(seed.request.proposal.immutable_objective, expected);
            assert_eq!(seed.request.proposal.nodes[0].objective, expected);
            assert_eq!(
                seed.request.approval.owner_prompt_sha256,
                Sha256Digest::hash(raw.as_bytes())
            );
            let active = session
                .platform
                .memory()
                .active_goal_plan(context.task_id)
                .unwrap();
            assert_eq!(active.goal.immutable_objective, expected);
            assert_eq!(
                session
                    .platform
                    .memory()
                    .message(seed.request.source_message_id)
                    .unwrap()
                    .content,
                raw
            );
            assert_eq!(session.initial_continuation, raw);
            assert_eq!(
                session.initial_continuation_evidence_sha256,
                Sha256Digest::hash(raw.as_bytes())
            );
            let evidence = session
                .platform
                .evidence()
                .verify(session.initial_continuation_evidence_sha256)
                .unwrap();
            assert_eq!(
                session
                    .platform
                    .evidence()
                    .read_verified(evidence.sha256, evidence.bytes, 1024 * 1024)
                    .unwrap(),
                raw.as_bytes()
            );
            assert_eq!(messages(&session), 1);
            assert!(
                !session
                    .platform
                    .layout()
                    .agent_workflows
                    .join("goal-control.db")
                    .exists()
            );
            drop(session);
            let reopened = fixture.open(false, T + 100).unwrap();
            assert_eq!(reopened.context.session(), &context);
            assert_eq!(reopened.intake, intake);
            assert_eq!(
                ready(&reopened).1.integrity_sha256,
                checkpoint.integrity_sha256
            );
            assert_eq!(reopened.initial_continuation, raw);
            assert_eq!(messages(&reopened), 1);
            assert_eq!(
                std::fs::read(root.path().join(RECORD)).unwrap(),
                original_bootstrap
            );
            assert_eq!(
                reopened
                    .platform
                    .memory()
                    .message(seed.request.source_message_id)
                    .unwrap()
                    .content,
                raw
            );
            assert!(
                !reopened
                    .platform
                    .layout()
                    .agent_workflows
                    .join("goal-control.db")
                    .exists()
            );
            fixture.source_unchanged();
        }
    }
    fn recovery_checkpoint(s:&mut NativeChatSession,handles:Vec<String>,at:i64)->WorkerCheckpoint {
        let scope=s.context.session().clone();let head=s.platform.memory().worker_lease_head(scope.task_id,WorkerLane::Background).unwrap();
        let old=s.platform.memory().worker_checkpoint_record(head.last_checkpoint_id.unwrap()).unwrap();
        s.platform.commit_worker_checkpoint(&WorkerCheckpointCommit {event_id:EventId::new(),checkpoint:WorkerCheckpointDraft {
            checkpoint_id:CheckpointId::new(),lease_id:head.lease_id,worker_id:head.worker_id,task_id:scope.task_id,lane:WorkerLane::Background,
            generation:head.generation,expected_transition_count:head.transition_count,plan_id:scope.plan_id,plan_revision:scope.plan_revision,
            plan_integrity_sha256:scope.plan_integrity_sha256,capsule_id:old.capsule_id,capsule_integrity_sha256:old.capsule_integrity_sha256,
            expected_previous_checkpoint_id:Some(old.checkpoint_id),expected_previous_checkpoint_sha256:Some(old.integrity_sha256),
            current_action_attempt_id:None,open_external_handles:handles,remaining_budgets:old.remaining_budgets,created_at_ms:at,
        }}).unwrap().checkpoint
    }
    fn recovery_report(s:&NativeChatSession,cp:&WorkerCheckpoint,outcome:ExternalHandleOutcome,at:i64)->ExternalHandleReconciliation {
        let handle=cp.open_external_handles[0].clone();
        let value=json!({"schema":"local-ai.native-worker-handle-observation.v1","execution_host_id":s.context.host_id(),
            "conversation_id":s.context.conversation_id(),"task_id":cp.task_id,"workbench_id":s.context.session().workbench_id,
            "checkpoint_sha256":cp.integrity_sha256,"handle":handle,"observed_at_ms":at,"outcome":outcome,
            "receipt":{"component_fixture":"Core intent boundary only; actual OS receipt tested separately"},"command_replayed":false,"process_stopped_by_recovery":false});
        ExternalHandleReconciliation {handle,outcome,evidence_sha256:s.platform.evidence().put_bytes(&serde_json::to_vec(&value).unwrap()).unwrap().sha256,observed_at_ms:at}
    }
    fn recovery_journals(root:&Path)->Vec<PathBuf>{fs::read_dir(root).unwrap().filter_map(|e|{let p=e.unwrap().path();p.file_name().unwrap().to_str().is_some_and(|n|n.starts_with("native-chat-worker-")&&n.ends_with(".json")).then_some(p)}).collect()}
    #[test]
    fn native_handle_recovery_coverage_and_running_release_fail_before_intent_without_replay() {
        let f=Fixture::new(false);let mut s=f.open(true,T+10).unwrap();let handle=format!("job:{}",JobId::new());
        let cp=recovery_checkpoint(&mut s,vec![handle.clone()],T+20);let head=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
        let root=s.context.paths().root().to_path_buf();let before=recovery_journals(&root);let context=s.context.clone();
        let exe=Sha256Digest::hash(b"new backend executable component identity");let boot=Sha256Digest::hash(&f.boot);
        let failure=execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),exe,boot,T+40,&[],&root).unwrap_err().to_string();assert!(failure.contains(&handle)&&failure.contains("nothing was replayed"));
        let running=recovery_report(&s,&cp,ExternalHandleOutcome::Adopted,T+30);
        let failure=s.platform.release_worker_lease(&WorkerLeaseRelease{event_id:EventId::new(),lease_id:head.lease_id,worker_id:head.worker_id,task_id:head.task_id,lane:head.lane,generation:head.generation,expected_transition_count:head.transition_count,occurred_at_ms:T+40,reconciliation:vec![running],rationale:"ordinary release must still reject adopted handles".into()}).unwrap_err().to_string();assert!(failure.contains("released lease cannot retain adopted"));
        let mut corrupt=recovery_report(&s,&cp,ExternalHandleOutcome::Stopped,T+30);corrupt.evidence_sha256=Sha256Digest::hash(b"missing receipt");
        assert!(execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),exe,boot,T+40,&[corrupt],&root).is_err());
        let mut foreign=recovery_report(&s,&cp,ExternalHandleOutcome::Stopped,T+30);let mut value:Value=serde_json::from_slice(&s.platform.evidence().read_verified(foreign.evidence_sha256,s.platform.evidence().verify(foreign.evidence_sha256).unwrap().bytes,1024*1024).unwrap()).unwrap();value["task_id"]=json!(TaskId::new());foreign.evidence_sha256=s.platform.evidence().put_bytes(&serde_json::to_vec(&value).unwrap()).unwrap().sha256;
        assert!(execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),exe,boot,T+40,&[foreign],&root).is_err());
        assert_eq!(recovery_journals(&root),before);assert_eq!(s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap(),head);assert_eq!(messages(&s),1);f.source_unchanged();
    }
    #[test]
    fn resource_episode_rollover_adopts_exact_live_job_and_keeps_original_task() {
        let f=Fixture::new(false);let mut s=f.open(true,T+10).unwrap();
        let handle=format!("job:{}",JobId::new());let cp=recovery_checkpoint(&mut s,vec![handle.clone()],T+20);
        let initial=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
        // Advance retained lease renewals, not wall-clock sleeps or task limits.
        let rollover_at=initial.hard_deadline_at_ms-59_000;
        let mut at=T+10+20*60*1000;
        while at<rollover_at {s.renew_worker(at).unwrap();at+=20*60*1000;}
        s.renew_worker(rollover_at).unwrap();
        let old=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
        assert!(rollover_at<old.expires_at_ms);
        let observation=recovery_report(&s,&cp,ExternalHandleOutcome::Adopted,rollover_at);
        let host=s.context.host_id().to_owned();
        let state=s.reconcile_worker_episode(old.lease_id,NativeHostObservation {execution_host_id:&host,boot_observation:&f.boot},&[observation.clone()],rollover_at+1).unwrap();
        let NativeLeaseReadiness::Ready {lease,checkpoint}=state else {panic!("verified live handle should be adopted at rollover")};
        assert_eq!(lease.task_id,initial.task_id);assert_eq!(lease.generation,old.generation+1);
        assert!(lease.hard_deadline_at_ms>old.hard_deadline_at_ms);
        assert_eq!(checkpoint.open_external_handles,vec![handle]);
        assert_eq!(s.platform.memory().worker_lease_acquisition(lease.lease_id).unwrap().reconciliation,vec![observation]);
        assert_eq!(messages(&s),1,"No owner prompt, model request, command or job was replayed");
        f.source_unchanged();
    }
    #[test]
    fn native_handle_recovery_frozen_reports_survive_each_episode_crash_window() {
        for stage in ["intent","registration","release","claim"] {
            let f=Fixture::new(false);let mut s=f.open(true,T+10).unwrap();let cp=recovery_checkpoint(&mut s,vec![format!("job:{}",JobId::new())],T+20);
            let head=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();let context=s.context.clone();let root=context.paths().root().to_path_buf();
            let exe=Sha256Digest::hash(b"changed backend executable component identity");let boot=Sha256Digest::hash(&f.boot);
            let first=recovery_report(&s,&cp,ExternalHandleOutcome::Stopped,T+30);INTERRUPT_EPISODE_AT.with(|v|v.set(Some(stage)));
            assert!(execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),exe,boot,T+40,&[first.clone()],&root).unwrap_err().to_string().contains("Synthetic"));
            let current=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
            let next=if current.lease_id!=head.lease_id {recover_episode_checkpoint(&mut s.platform,&context,&root,&current).unwrap()} else {
                let fresh=recovery_report(&s,&cp,ExternalHandleOutcome::Stopped,T+45);
                execute_worker_episode(&mut s.platform,&context,Some(&current),Some(&cp),exe,boot,T+50,&[fresh],&root).unwrap()
            };
            assert_eq!(next.generation,head.generation+1);assert!(s.platform.memory().worker_checkpoint_record(next.last_checkpoint_id.unwrap()).unwrap().open_external_handles.is_empty());
            let event=s.platform.memory().worker_lease_acquisition(next.lease_id).unwrap();assert_eq!(event.reconciliation,vec![first]);
            assert_eq!(s.platform.memory().worker_registration(next.worker_id).unwrap().executable_sha256,exe);
            assert_eq!(recovery_journals(&root).len(),2);assert_eq!(messages(&s),1);f.source_unchanged();
        }
    }
    #[test]
    fn native_handle_recovery_preserves_ambiguous_legacy_empty_intent_and_claim_scope() {
        for legacy in [true,false] {
            let f=Fixture::new(false);let mut s=f.open(true,T+10).unwrap();let cp=recovery_checkpoint(&mut s,vec![format!("job:{}",JobId::new())],T+20);
            let head=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();let context=s.context.clone();let root=context.paths().root().to_path_buf();let exe=Sha256Digest::hash(b"new backend identity");let boot=Sha256Digest::hash(&f.boot);let report=recovery_report(&s,&cp,ExternalHandleOutcome::Stopped,T+30);
            INTERRUPT_EPISODE_AT.with(|v|v.set(Some("intent")));assert!(execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),exe,boot,T+40,&[report.clone()],&root).is_err());
            let name=format!("native-chat-worker-{}-{exe}-{boot}.json",head.lease_id);let path=root.join(name);let mut value:Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            // Isolated old-version/corruption fixtures only, never owner metadata.
            if legacy {value.as_object_mut().unwrap().remove("source_checkpoint_sha256");value["claim"]["reconciliation"]=json!([]);value["checkpoint"]["checkpoint"]["open_external_handles"]=json!([]);}
            else {value["claim"]["task_id"]=json!(TaskId::new());}
            fs::write(&path,serde_json::to_vec(&value).unwrap()).unwrap();let before=fs::read(&path).unwrap();
            assert!(execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),exe,boot,T+50,&[report],&root).is_err());assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap(),head);
        }
    }

    #[cfg(windows)]
    fn recovery_native_pin(name:&str,variable:&str)->local_ai_tools::process::PinnedExecutable {
        let path=PathBuf::from(std::env::var_os(variable).expect("Explicit accepted native CPU artifact"));
        let sha=Sha256Digest::hash(&fs::read(&path).unwrap());
        let expected:Sha256Digest=std::env::var(format!("{variable}_SHA256")).expect("Exact accepted native CPU artifact hash").parse().unwrap();assert_eq!(sha,expected);
        local_ai_tools::process::PinnedExecutable{name:name.into(),path,sha256:sha}
    }
    #[cfg(windows)]
    fn recovery_start_named_native_job(manager:&local_ai_tools::process::native_windows::WindowsProcessManager,evidence:&local_ai_store::EvidenceStore)->(String,ActionAttemptId) {
        use local_ai_controller::{ActionProposal,ToolExecutor};
        use local_ai_tools::{ToolCatalog,ToolName,ToolVersion,QualificationState,ToolHealth,ToolHealthState};
        use local_ai_tools::process::{ProcessToolIdentity,native_windows::tools::{registrations,NativeProcessToolExecutor}};
        let identity=ProcessToolIdentity {version:ToolVersion::parse("1.0.0").unwrap(),adapter_revision:"native-recovery-component-fixture".into(),adapter_sha256:Sha256Digest::hash(b"component descriptor only"),qualification:QualificationState::Qualified,qualification_evidence_sha256:Some(Sha256Digest::hash(b"component only, not model admission")),health:ToolHealth {state:ToolHealthState::Available,checked_at_ms:1,detail:"isolated CPU fixture".into()}};
        let mut catalog=ToolCatalog::new(ToolSchemaLimits::default());for registration in registrations(&identity,manager).unwrap(){catalog.register(registration).unwrap();}
        let action=ActionId::new();let attempt=ActionAttemptId::new();
        let input=json!({"action":"start","name":"completed-handoff","process":{"shell":"cmd","command":"echo once>>native-job-once.txt","working_directory":".","timeout_ms":10000},"wait_ms":0});
        let grant=CapabilityGrant {name:CapabilityName::parse("process.job").unwrap(),scope:ResourceScope::Exact(ResourceId::parse("workspace:native-recovery-fixture").unwrap()),budget:GrantBudget {max_calls:Some(1),max_bytes:None,expires_at_ms:None}};
        let pinned=catalog.pin_attempt(catalog.revision(),&ToolName::parse("process.job").unwrap(),action,&input,vec![grant.clone()],manager.configuration_sha256().unwrap(),manager.isolation_sha256().unwrap()).unwrap();
        let proposal=ActionProposal {action_id:action,session_id:SessionId::new(),correlation_id:CorrelationId::new(),idempotency_key:IdempotencyKey::new(),retry_safety:RetrySafety::RequiresReconciliation,action_kind:"process.job".into(),required_grant:grant,input};let mut cancelled=||false;
        let mut executor=NativeProcessToolExecutor {manager,evidence,catalog:&catalog,attempt:pinned,action_attempt_id:attempt,prepared_at_ms:1,cancelled:&mut cancelled,execution_workspace_root:None,draft_overlay_sha256:None};
        let result=executor.execute(&proposal).unwrap();assert_eq!(result.output["results"][0]["receipt"]["job_id"],action.to_string());
        let start=std::time::Instant::now();while manager.observe(attempt).unwrap().output.is_none(){assert!(start.elapsed()<std::time::Duration::from_secs(30));std::thread::sleep(std::time::Duration::from_millis(20));}
        assert_eq!(manager.observe(attempt).unwrap().output.unwrap()["exit_code"],0);
        (action.to_string(),attempt)
    }
    #[cfg(windows)]
    #[test]
    #[ignore="requires explicit accepted native Windows worker/process/terminal supervisor pins; no model or network"]
    fn actual_native_handle_recovery_keeps_same_core_fifo_goal_and_files_without_job_relaunch() {
        use local_ai_tools::process::{WindowsAccessMode,native_windows::{WindowsProcessProfile,WindowsProcessManager,WindowsTerminalSupervisorProfile}};
        let mut f=Fixture::new(false);f.first.durable_authorized=true;let mut s=f.open(true,T+10).unwrap();assert!(s.intake.owner_durable_authorized);
        let mut chat=f.chat.clone();chat.core_binding=Some(crate::owner_ui_registry::CoreBinding {conversation_id:chat.conversation_id,source_project_id:None,session:Some(s.context.session().clone())});
        let context=s.context.clone();let root=context.paths().root().to_path_buf();let queue=root.join("owner-prompts.sqlite");
        crate::native_prompt_inbox::enqueue_owner_received(&queue,&root,&chat,&f.first.request_id,json!({"text":f.first.text}),T,true).unwrap();
        crate::native_prompt_inbox::NativePromptInbox::open(&queue,&root,&chat,context.session().task_id,"America/Phoenix",T).unwrap().acknowledge_initial(&f.first.request_id,&s.intake).unwrap();
        crate::native_prompt_inbox::enqueue_owner_received(&queue,&root,&chat,&uuid::Uuid::new_v4().to_string(),json!({"text":"Keep the original pending followup"}),T+1,false).unwrap();
        let queued=crate::chat_queue::execute(&queue,&serde_json::to_vec(&json!({"action":"list","chat_id":chat.id})).unwrap()).unwrap();let owner_bytes=fs::read(f.source.join("owner.txt")).unwrap();
        let profile=WindowsProcessProfile {version:1,chat_id:context.conversation_id(),mode:WindowsAccessMode::Full,workspace_root:Some(context.target().root().to_path_buf()),state_root:root.join("durable-processes"),evidence_root:s.platform.evidence().root().to_path_buf(),
            worker:recovery_native_pin("native-worker","LOCAL_AI_NATIVE_WINDOWS_WORKER"),supervisor:recovery_native_pin("process-supervisor","LOCAL_AI_NATIVE_PROCESS_SUPERVISOR"),shells:vec![],project_access:None,maximum_timeout_ms:60000};
        let manager=WindowsProcessManager::new(profile).unwrap();let (id,attempt)=recovery_start_named_native_job(&manager,s.platform.evidence());
        let cmd=local_ai_host::windows_text::system_directory().unwrap().join("cmd.exe");
        let terminal=WindowsTerminalSupervisorProfile {version:1,chat_id:context.conversation_id(),mode:WindowsAccessMode::Full,workspace_root:context.target().root().to_path_buf(),state_root:root.join("durable-terminals"),evidence_root:s.platform.evidence().root().to_path_buf(),supervisor:recovery_native_pin("terminal-supervisor","LOCAL_AI_NATIVE_TERMINAL_SUPERVISOR"),programs:BTreeMap::from([("cmd".into(),local_ai_tools::process::PinnedExecutable{name:"cmd".into(),sha256:Sha256Digest::hash(&fs::read(&cmd).unwrap()),path:cmd})]),fixed_environment:BTreeMap::from([("SystemRoot".into(),std::env::var("SystemRoot").unwrap())]),maximum_input_bytes:65536,maximum_output_bytes:65536,terminate_grace_ms:2000,control_timeout_ms:10000};
        let cp=recovery_checkpoint(&mut s,vec![format!("job:{id}")],T+20);let head=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
        let reports=crate::native_chat_worker::handle_recovery::observe_windows(&s.platform,&context,manager.profile(),&terminal,&cp,T+30).unwrap();assert_eq!(reports.len(),1);assert_eq!(reports[0].outcome,ExternalHandleOutcome::Stopped);
        let before=manager.observe(attempt).unwrap();let new_exe=Sha256Digest::hash(b"different retained backend executable identity component proof");let boot=Sha256Digest::hash(&f.boot);
        let next=execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),new_exe,boot,T+40,&reports,&root).unwrap();assert_eq!(next.generation,head.generation+1);assert_eq!(s.platform.memory().worker_registration(next.worker_id).unwrap().executable_sha256,new_exe);
        assert!(s.platform.memory().worker_checkpoint_record(next.last_checkpoint_id.unwrap()).unwrap().open_external_handles.is_empty());assert_eq!(s.platform.memory().worker_checkpoint_record(cp.checkpoint_id).unwrap(),cp);
        let reopened=WindowsProcessManager::new(manager.profile().clone()).unwrap();assert_eq!(serde_json::to_value(reopened.observe(attempt).unwrap()).unwrap(),serde_json::to_value(before).unwrap());assert_eq!(fs::read_to_string(f.source.join("native-job-once.txt")).unwrap().lines().count(),1);
        assert_eq!(fs::read(f.source.join("owner.txt")).unwrap(),owner_bytes);assert_eq!(messages(&s),1);assert_eq!(s.context.session(),context.session());assert!(s.intake.owner_durable_authorized);
        assert_eq!(crate::chat_queue::execute(&queue,&serde_json::to_vec(&json!({"action":"list","chat_id":chat.id})).unwrap()).unwrap(),queued);
        // Real retained manager negatives: wrong scope, corrupted final output,
        // and missing terminal broker/receipt do not authorize transition/replay.
        let mut foreign=manager.profile().clone();foreign.chat_id=ConversationId::new();assert!(crate::native_chat_worker::handle_recovery::observe_windows(&s.platform,&context,&foreign,&terminal,&cp,T+50).is_err());
        let result_path=manager.profile().state_root.join(context.conversation_id().to_string()).join(attempt.to_string()).join("result.json");let bytes=fs::read(&result_path).unwrap();let mut corrupt:Value=serde_json::from_slice(&bytes).unwrap();corrupt["output_sha256"]=json!(Sha256Digest::hash(b"corrupt output"));fs::write(&result_path,serde_json::to_vec(&corrupt).unwrap()).unwrap();assert!(crate::native_chat_worker::handle_recovery::observe_windows(&s.platform,&context,manager.profile(),&terminal,&cp,T+50).is_err());fs::write(&result_path,bytes).unwrap();
        let terminal_cp=recovery_checkpoint(&mut s,vec![format!("terminal:{}",TerminalSessionId::new())],T+50);
        let failure=crate::native_chat_worker::handle_recovery::observe_windows(&s.platform,&context,manager.profile(),&terminal,&terminal_cp,T+60).unwrap_err().to_string();assert!(failure.contains("terminal:")&&failure.contains("Nothing was replayed"));
        assert_eq!(fs::read_to_string(f.source.join("native-job-once.txt")).unwrap().lines().count(),1);
        println!("actual accepted native worker + supervisors; one real finished job, changed-executable Core episode, FIFO/durable authorization/source bytes preserved; no model/network or job replay");
    }

    #[test]
    fn native_handle_recovery_ordinary_reopen_finds_claimed_intent_and_commits_checkpoint() {
        let f=Fixture::new(false);let mut s=f.open(true,T+10).unwrap();let context=s.context.clone();let root=context.paths().root().to_path_buf();
        let initial=s.platform.memory().worker_lease_head(context.session().task_id,WorkerLane::Background).unwrap();
        let initial_cp=s.platform.memory().worker_checkpoint_record(initial.last_checkpoint_id.unwrap()).unwrap();let boot=Sha256Digest::hash(&f.boot);
        // Model an older backend's retained worker identity, without changing
        // the executable or starting another controller/model. The successor
        // uses this actual test executable's identity, so ordinary open can
        // select Ready rather than an intentionally foreign-executable state.
        let older=execute_worker_episode(&mut s.platform,&context,Some(&initial),Some(&initial_cp),Sha256Digest::hash(b"older backend binary identity"),boot,T+15,&[],&root).unwrap();
        let cp=recovery_checkpoint(&mut s,vec![format!("job:{}",JobId::new())],T+20);
        let prior=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();assert_eq!(prior.lease_id,older.lease_id);
        let report=recovery_report(&s,&cp,ExternalHandleOutcome::Stopped,T+30);let actual_exe=current_executable_digest().unwrap();
        INTERRUPT_EPISODE_AT.with(|v|v.set(Some("claim")));
        assert!(execute_worker_episode(&mut s.platform,&context,Some(&prior),Some(&cp),actual_exe,boot,T+40,&[report.clone()],&root).unwrap_err().to_string().contains("Synthetic"));
        let claimed=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();assert_eq!(claimed.generation,prior.generation+1);assert!(claimed.last_checkpoint_id.is_none());
        drop(s);
        // Exercise the ordinary NativeChatSession::open join, not a direct
        // call of recover_episode_checkpoint or replay with saved old params.
        let reopened=f.open(false,T+50).unwrap();let (head,checkpoint)=ready(&reopened);
        assert_eq!(head.lease_id,claimed.lease_id);assert_eq!(head.generation,claimed.generation);assert!(checkpoint.open_external_handles.is_empty());
        assert_eq!(reopened.platform.memory().worker_checkpoint_record(cp.checkpoint_id).unwrap(),cp);
        assert_eq!(reopened.platform.memory().worker_lease_acquisition(head.lease_id).unwrap().reconciliation,vec![report]);
        assert_eq!(reopened.context.session(),context.session());assert_eq!(messages(&reopened),1);assert_eq!(recovery_journals(&root).len(),3);f.source_unchanged();
    }

    #[test]
    fn atomic_running_episode_handoff_preserves_scope_and_crash_reentry() {
        for stage in ["intent","registration","handoff"] {
            let f=Fixture::new(false);let mut s=f.open(true,T+10).unwrap();
            let cp=recovery_checkpoint(&mut s,vec![format!("job:{}",JobId::new())],T+20);
            let head=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
            let context=s.context.clone();let root=context.paths().root().to_path_buf();
            let exe=current_executable_digest().unwrap();let boot=Sha256Digest::hash(&f.boot);
            let report=recovery_report(&s,&cp,ExternalHandleOutcome::Adopted,T+30);
            INTERRUPT_EPISODE_AT.with(|v|v.set(Some(stage)));
            assert!(execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),exe,boot,T+40,&[report.clone()],&root).unwrap_err().to_string().contains("Synthetic"));
            let current=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
            if stage=="handoff" {
                assert_eq!(current.generation,head.generation+1);assert!(current.last_checkpoint_id.is_some());
                drop(s);let reopened=f.open(false,T+50).unwrap();
                assert_eq!(ready(&reopened).0,&current);assert_eq!(messages(&reopened),1);
                reopened.platform.memory().logical_integrity_report(reopened.platform.evidence()).unwrap();
            } else {
                assert_eq!(current,head);
                let fresh=recovery_report(&s,&cp,ExternalHandleOutcome::Adopted,T+45);
                let next=execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),exe,boot,T+50,&[fresh],&root).unwrap();
                assert_eq!(next.generation,head.generation+1);
                let event=s.platform.memory().worker_lease_acquisition(next.lease_id).unwrap();assert_eq!(event.reconciliation,vec![report]);
                assert_eq!(event.event_kind,WorkerLeaseEventKind::HandedOff);
                s.platform.memory().logical_integrity_report(s.platform.evidence()).unwrap();
            }
            f.source_unchanged();
        }
    }
    #[cfg(windows)]
    fn recovery_start_running_native_job(manager:&local_ai_tools::process::native_windows::WindowsProcessManager,evidence:&local_ai_store::EvidenceStore)->(String,ActionAttemptId) {
        use local_ai_controller::{ActionProposal,ToolExecutor};
        use local_ai_tools::{ToolCatalog,ToolName,ToolVersion,QualificationState,ToolHealth,ToolHealthState};
        use local_ai_tools::process::{ProcessToolIdentity,native_windows::tools::{registrations,NativeProcessToolExecutor}};
        let identity=ProcessToolIdentity {version:ToolVersion::parse("1.0.0").unwrap(),adapter_revision:"native-recovery-component-fixture".into(),adapter_sha256:Sha256Digest::hash(b"component descriptor only"),qualification:QualificationState::Qualified,qualification_evidence_sha256:Some(Sha256Digest::hash(b"component only, not model admission")),health:ToolHealth {state:ToolHealthState::Available,checked_at_ms:1,detail:"isolated CPU fixture".into()}};
        let mut catalog=ToolCatalog::new(ToolSchemaLimits::default());for registration in registrations(&identity,manager).unwrap(){catalog.register(registration).unwrap();}
        let action=ActionId::new();let attempt=ActionAttemptId::new();
        let input=json!({"action":"start","name":"running-handoff","process":{"shell":"powershell","command":"Add-Content job-once.txt once; while(!(Test-Path finish-job)){ Add-Content job-heartbeat.txt tick; Start-Sleep -Milliseconds 100 }; Write-Output DONE","working_directory":".","timeout_ms":60000},"wait_ms":0});
        let grant=CapabilityGrant {name:CapabilityName::parse("process.job").unwrap(),scope:ResourceScope::Exact(ResourceId::parse("workspace:native-recovery-fixture").unwrap()),budget:GrantBudget {max_calls:Some(1),max_bytes:None,expires_at_ms:None}};
        let pinned=catalog.pin_attempt(catalog.revision(),&ToolName::parse("process.job").unwrap(),action,&input,vec![grant.clone()],manager.configuration_sha256().unwrap(),manager.isolation_sha256().unwrap()).unwrap();
        let proposal=ActionProposal {action_id:action,session_id:SessionId::new(),correlation_id:CorrelationId::new(),idempotency_key:IdempotencyKey::new(),retry_safety:RetrySafety::RequiresReconciliation,action_kind:"process.job".into(),required_grant:grant,input};let mut cancelled=||false;
        let mut executor=NativeProcessToolExecutor {manager,evidence,catalog:&catalog,attempt:pinned,action_attempt_id:attempt,prepared_at_ms:1,cancelled:&mut cancelled,execution_workspace_root:None,draft_overlay_sha256:None};
        let result=executor.execute(&proposal).unwrap();assert_eq!(result.output["results"][0]["receipt"]["job_id"],action.to_string());
        (action.to_string(),attempt)
    }

    #[cfg(windows)]
    #[test]
    #[ignore="requires exact accepted native Windows worker and supervisor pins; real isolated CPU processes, no model/network"]
    fn actual_running_job_and_terminal_survive_core_owner_replacement_once() {
        use local_ai_tools::process::{WindowsAccessMode,DurableTerminalStartRequest,ProcessRunRequest,DurableTerminalCommandKind,
            native_windows::{WindowsProcessProfile,WindowsProcessManager,WindowsTerminalSupervisorProfile,WindowsDurableTerminalManager}};
        fn until(mut check:impl FnMut()->bool){let start=std::time::Instant::now();while !check(){assert!(start.elapsed()<std::time::Duration::from_secs(30));std::thread::sleep(std::time::Duration::from_millis(20));}}
        let mut f=Fixture::new(false);f.first.durable_authorized=true;let mut s=f.open(true,T+10).unwrap();
        let context=s.context.clone();let root=context.paths().root().to_path_buf();let work=context.target().root().to_path_buf();
        let mut chat=f.chat.clone();chat.core_binding=Some(crate::owner_ui_registry::CoreBinding{conversation_id:chat.conversation_id,source_project_id:None,session:Some(context.session().clone())});
        let queue=root.join("owner-prompts.sqlite");
        crate::native_prompt_inbox::enqueue_owner_received(&queue,&root,&chat,&f.first.request_id,json!({"text":f.first.text}),T,true).unwrap();
        crate::native_prompt_inbox::NativePromptInbox::open(&queue,&root,&chat,context.session().task_id,"America/Phoenix",T).unwrap().acknowledge_initial(&f.first.request_id,&s.intake).unwrap();
        crate::native_prompt_inbox::enqueue_owner_received(&queue,&root,&chat,&uuid::Uuid::new_v4().to_string(),json!({"text":"Preserve this pending owner request during running handoff"}),T+1,false).unwrap();
        let queued=crate::chat_queue::execute(&queue,&serde_json::to_vec(&json!({"action":"list","chat_id":chat.id})).unwrap()).unwrap();
        let original=ready(&s).0.clone();let cp=ready(&s).1.clone();
        let oldexe=Sha256Digest::hash(b"prior backend executable; isolated component identity");
        execute_worker_episode(&mut s.platform,&context,Some(&original),Some(&cp),oldexe,Sha256Digest::hash(&f.boot),T+20,&[],&root).unwrap();
        let manager=WindowsProcessManager::new(WindowsProcessProfile{version:1,chat_id:context.conversation_id(),mode:WindowsAccessMode::Full,
            workspace_root:Some(work.clone()),state_root:root.join("durable-processes"),evidence_root:s.platform.evidence().root().to_path_buf(),
            worker:recovery_native_pin("worker","LOCAL_AI_NATIVE_WINDOWS_WORKER"),supervisor:recovery_native_pin("process-supervisor","LOCAL_AI_NATIVE_PROCESS_SUPERVISOR"),shells:vec![],project_access:None,maximum_timeout_ms:60000}).unwrap();
        let (job,attempt)=recovery_start_running_native_job(&manager,s.platform.evidence());
        let ps=local_ai_host::windows_text::system_directory().unwrap().join("WindowsPowerShell/v1.0/powershell.exe").canonicalize().unwrap();
        let terminal=WindowsDurableTerminalManager::new(WindowsTerminalSupervisorProfile{version:1,chat_id:context.conversation_id(),mode:WindowsAccessMode::Full,
            workspace_root:work.clone(),state_root:root.join("durable-terminals"),evidence_root:s.platform.evidence().root().to_path_buf(),
            supervisor:recovery_native_pin("terminal-supervisor","LOCAL_AI_NATIVE_TERMINAL_SUPERVISOR"),
            programs:BTreeMap::from([("powershell".into(),local_ai_tools::process::PinnedExecutable{name:"powershell".into(),sha256:Sha256Digest::hash(&fs::read(&ps).unwrap()),path:ps})]),
            fixed_environment:BTreeMap::from([("SystemRoot".into(),std::env::var("SystemRoot").unwrap())]),maximum_input_bytes:65536,maximum_output_bytes:65536,terminate_grace_ms:2000,control_timeout_ms:10000}).unwrap();
        let term=TerminalSessionId::new();
        let request=DurableTerminalStartRequest{terminal_session_id:term,action_attempt_id:ActionAttemptId::new(),process:ProcessRunRequest{program:"powershell".into(),
            arguments:vec!["-NoLogo".into(),"-NoProfile".into(),"-Command".into(),"Add-Content terminal-once.txt once; Write-Output READY; $v=[Console]::ReadLine(); Add-Content terminal-input.txt $v; Write-Output DONE".into()],
            working_directory:Some(".".into()),environment:BTreeMap::new(),timeout_ms:60000},rows:24,columns:80};
        terminal.prepare(&request,T+25).unwrap();terminal.launch(term,T+26).unwrap();
        until(||fs::read_to_string(work.join("job-heartbeat.txt")).is_ok_and(|s|s.lines().count()>=2)&&work.join("terminal-once.txt").exists());
        let first=manager.verify_running_claim(attempt).unwrap();assert!(first.output.is_none());
        let cp=recovery_checkpoint(&mut s,vec![format!("job:{job}"),format!("terminal:{term}")],T+30);
        let old=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
        let claim_path=manager.profile().state_root.join(context.conversation_id().to_string()).join(attempt.to_string()).join("launch.claim");
        let claim_bytes=fs::read(&claim_path).unwrap();fs::write(&claim_path,b"foreign request").unwrap();
        assert!(crate::native_chat_worker::handle_recovery::observe_windows(&s.platform,&context,manager.profile(),terminal.profile(),&cp,T+32).is_err());
        assert_eq!(s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap(),old);
        fs::write(&claim_path,claim_bytes).unwrap();

        // The existing actual OS Core lock rejects a competing controller while the old one is alive.
        assert!(f.open(false,T+35).is_err());
        let before_ticks=fs::read_to_string(work.join("job-heartbeat.txt")).unwrap().lines().count();
        let scope=context.session().clone();let owner_bytes=fs::read(work.join("owner.txt")).unwrap();
        drop(s); // only Core/controller custody ends; neither native supervisor is stopped.
        let mut reopened=f.open(false,T+40).unwrap();
        let process_profile=manager.profile().clone();let terminal_profile=terminal.profile().clone();
        let reports=crate::native_chat_worker::handle_recovery::observe_windows(&reopened.platform,&context,&process_profile,&terminal_profile,&cp,T+45).unwrap();
        assert_eq!(reports.iter().filter(|r|r.outcome==ExternalHandleOutcome::Adopted).count(),2);
        reopened.reconcile_worker_episode(old.lease_id,NativeHostObservation{execution_host_id:"H1",boot_observation:&f.boot},&reports,T+50).unwrap();
        let next=ready(&reopened).0;assert_eq!(next.generation,old.generation+1);
        assert_eq!(ready(&reopened).1.open_external_handles,cp.open_external_handles);
        assert_eq!(reopened.platform.memory().worker_registration(next.worker_id).unwrap().executable_sha256,current_executable_digest().unwrap());
        assert_eq!(reopened.context.session(),&scope);assert_eq!(messages(&reopened),1);assert!(reopened.intake.owner_durable_authorized);
        assert_eq!(crate::chat_queue::execute(&queue,&serde_json::to_vec(&json!({"action":"list","chat_id":chat.id})).unwrap()).unwrap(),queued);

        assert_eq!(fs::read(work.join("owner.txt")).unwrap(),owner_bytes);
        let resumed=WindowsProcessManager::new(process_profile).unwrap();let observed=resumed.verify_running_claim(attempt).unwrap();
        assert_eq!(observed.request_sha256,first.request_sha256);assert_eq!(observed.configuration_sha256,first.configuration_sha256);
        until(||fs::read_to_string(work.join("job-heartbeat.txt")).is_ok_and(|s|s.lines().count()>before_ticks));
        let resumed_terminal=WindowsDurableTerminalManager::new(terminal_profile).unwrap();
        let command=EventId::new();let input=DurableTerminalCommandKind::Write{input:"one delivery".into(),submit:true};
        resumed_terminal.command(term,command,input.clone(),T+60).unwrap();resumed_terminal.command(term,command,input,T+60).unwrap();
        fs::write(work.join("finish-job"),b"finish").unwrap();
        until(||resumed.observe(attempt).unwrap().output.is_some()&&resumed_terminal.reconcile(term,T+70).unwrap().result.is_some());
        assert_eq!(fs::read_to_string(work.join("job-once.txt")).unwrap().lines().count(),1);
        assert_eq!(fs::read_to_string(work.join("terminal-once.txt")).unwrap().lines().count(),1);
        assert_eq!(fs::read_to_string(work.join("terminal-input.txt")).unwrap().lines().collect::<Vec<_>>(),vec!["one delivery"]);
        reopened.platform.memory().logical_integrity_report(reopened.platform.evidence()).unwrap();
        println!("Actual running native job + ConPTY broker: same request/attempt/command sequence, exclusive Core custody, changed executable registration, heartbeat continuity, one launch each, no command replay; component qualification only");
    }

    #[test]
    fn running_episode_mixed_handles_and_true_expiry_preserve_exact_outcomes() {
        for expired in [false,true] {
            let f=Fixture::new(false);let mut s=f.open(true,T+10).unwrap();
            let handles=vec![format!("job:{}",JobId::new()),format!("job:{}",JobId::new())];
            let cp=recovery_checkpoint(&mut s,handles.clone(),T+20);
            let head=s.platform.memory().worker_lease_head(cp.task_id,WorkerLane::Background).unwrap();
            let at=if expired{head.expires_at_ms+1}else{T+40};
            let live=recovery_report(&s,&cp,ExternalHandleOutcome::Adopted,at-1);
            let mut second=cp.clone();second.open_external_handles=vec![handles[1].clone()];
            let stopped=recovery_report(&s,&second,ExternalHandleOutcome::Stopped,at-1);
            let context=s.context.clone();let root=context.paths().root().to_path_buf();
            let next=execute_worker_episode(&mut s.platform,&context,Some(&head),Some(&cp),current_executable_digest().unwrap(),Sha256Digest::hash(&f.boot),at,&[live,stopped],&root).unwrap();
            let saved=s.platform.memory().worker_checkpoint_record(next.last_checkpoint_id.unwrap()).unwrap();
            assert_eq!(saved.open_external_handles,vec![handles[0].clone()]);
            let acquisition=s.platform.memory().worker_lease_acquisition(next.lease_id).unwrap();
            assert_eq!(acquisition.event_kind,if expired{WorkerLeaseEventKind::TakenOver}else{WorkerLeaseEventKind::HandedOff});
            assert_eq!(acquisition.prior_status,Some(if expired{WorkerLeaseStatus::Expired}else{WorkerLeaseStatus::Active}));
            s.platform.memory().logical_integrity_report(s.platform.evidence()).unwrap();
            assert_eq!(messages(&s),1);f.source_unchanged();
        }
    }

    #[test]
    fn assignment_preflight_reads_genuine_core_and_rejects_foreign_task_without_replacement() {
        let f=Fixture::new(false);let session=f.open(true,T).unwrap();
        let context=session.context.session().clone();let expected_messages=messages(&session);let original_seed=fs::read(session.context.paths().root().join(RECORD)).unwrap();
        let mut chat=f.chat.clone();chat.core_binding=Some(crate::owner_ui_registry::CoreBinding {conversation_id:chat.conversation_id,source_project_id:chat.target.source_project_id(),session:Some(context.clone())});
        drop(session);
        verify_assignment_model_settled(&f.app,&chat,&f.config).unwrap();
        let mut wrong=chat.clone();wrong.core_binding.as_mut().unwrap().session.as_mut().unwrap().task_id=TaskId::new();
        assert!(verify_assignment_model_settled(&f.app,&wrong,&f.config).is_err());
        let folder=f.app.join("tool-runtime/chats").join(chat.conversation_id.to_string());
        assert_eq!(fs::read(folder.join(RECORD)).unwrap(),original_seed);
        let read=ReadOnlyMemoryView::open(&folder.join("core/memory.db"),std::time::Duration::from_secs(1)).unwrap();
        assert!(read.model_permit_head().unwrap().is_none());
        drop(read);
        let reopened=f.open(false,T+1).unwrap();assert_eq!(reopened.context.session(),&context);assert_eq!(messages(&reopened),expected_messages);f.source_unchanged();
    }

    #[test]
    fn assignment_terminal_recovery_obeys_existing_core_writer_lock() {
        let f=Fixture::new(false);
        let session=f.open(true,T).unwrap();
        let folder=session.context.paths().root().to_path_buf();
        let original_seed=fs::read(folder.join(RECORD)).unwrap();
        let original_messages=messages(&session);
        let original_permit=session.platform.memory().model_permit_head().unwrap();
        // A different Core owner can hold the lock without holding the native
        // bootstrap lock. Reassignment recovery must fail before opening stores.
        let blocked=open_assignment_reconciliation_core(&folder,&f.config,T+1);
        assert!(blocked.is_err());
        assert!(blocked.err().unwrap().to_string().contains("lock"));
        assert_eq!(messages(&session),original_messages);
        assert_eq!(session.platform.memory().model_permit_head().unwrap(),original_permit);
        assert_eq!(fs::read(folder.join(RECORD)).unwrap(),original_seed);
        drop(session);
        let recovered=open_assignment_reconciliation_core(&folder,&f.config,T+2).unwrap();
        assert_eq!(recovered.memory().model_permit_head().unwrap(),original_permit);
        assert_eq!(fs::read(folder.join(RECORD)).unwrap(),original_seed);
        recovered.memory().logical_integrity_report(recovered.evidence()).unwrap();
        f.source_unchanged();
    }

    #[test]
    fn owner_authorized_device_copy_resumes_exact_core_at_new_host_and_project_root() {
        fn copy_tree(source:&Path,destination:&Path){
            private_fs::create_directory(destination).unwrap();
            for item in fs::read_dir(source).unwrap(){let item=item.unwrap();let target=destination.join(item.file_name());
                if item.file_type().unwrap().is_dir(){copy_tree(&item.path(),&target)}else{
                    let mut input=File::open(item.path()).unwrap();let mut output=private_fs::create_file(&target,false).unwrap();io::copy(&mut input,&mut output).unwrap();
                }
            }
        }
        let fixture=Fixture::new(true);
        let source=fixture.open(true,T).unwrap();
        let original_vault=source.platform.credential_vault_path().unwrap();assert_eq!(original_vault,source.platform.layout().tool_runtime.join("credentials.sqlite3"));
        let source_provider=crate::native_worker_vault::NativeWorkerVault::select(crate::native_worker_vault::NativeVaultSelection::OwnerPrivateFile{platform_identity_sha256:Sha256Digest::hash(b"source device vault fixture"),path:fixture.app.join("source-device-vault.key")}).unwrap();
        let crate::platform::CumulativeCredentialVaultOpening::Create(key)=source_provider.opening(false).unwrap() else{panic!("new source vault")};
        drop(local_ai_vault::CredentialVault::create_with_key(&original_vault,key).unwrap());let original_vault_bytes=fs::read(&original_vault).unwrap();
        let scope=source.context.session().clone();let goal=source.platform.memory().active_goal_plan(scope.task_id).unwrap().goal.goal_id;
        let original=fixture.app.join("tool-runtime/chats").join(fixture.chat.conversation_id.to_string());
        let source_queue=original.join("owner-prompts.sqlite");
        crate::native_prompt_inbox::enqueue_owner_received(&source_queue,&original,&fixture.chat,&fixture.first.request_id,json!({"text":fixture.first.text}),T,false).unwrap();
        let inbox=crate::native_prompt_inbox::NativePromptInbox::open(&source_queue,&original,&fixture.chat,scope.task_id,&fixture.first.owner_iana_zone,T).unwrap();
        inbox.acknowledge_initial(&fixture.first.request_id,&source.intake).unwrap();
        let pending_id=uuid::Uuid::new_v4().to_string();let capture_id=uuid::Uuid::new_v4().to_string();
        use base64::Engine as _;
        let captured=base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aYZkAAAAASUVORK5CYII=").unwrap();
        let capture_turn=ModelTurnId::new();
        let source_activity_scope=crate::native_activity::ActivityScope{host_id:fixture.chat.host_id.clone(),agent_id:fixture.chat.agent_id.clone(),conversation_id:fixture.chat.conversation_id,session_id:SessionId::new(),task_id:scope.task_id,workbench_id:scope.workbench_id};
        let activity=crate::native_activity::NativeActivityStore::open(&original,source_activity_scope.clone(),source.platform.evidence()).unwrap();
        let capture_ordinal=activity.retain_device_capture_fixture(capture_turn,&captured).unwrap();drop(activity);
        let mut uploads=crate::native_attachments::AttachmentStore::open(&original,&fixture.chat).unwrap();
        uploads.save(&capture_id,"capture.png",captured.len() as u64,&mut &captured[..]).unwrap();uploads.publish(&pending_id,&capture_id).unwrap();drop(uploads);
        crate::native_prompt_inbox::enqueue_owner_received(&source_queue,&original,&fixture.chat,&pending_id,json!({"text":"Inspect this captured reference and preserve the original task.","attachments":[capture_id]}),T+1,false).unwrap();
        let source_prepared=inbox.poll_boundary().unwrap().unwrap();assert_eq!(source_prepared.client_request_id,pending_id);drop(inbox);
        drop(source);
        let bootstrap=fs::read(original.join(RECORD)).unwrap();
        let app=fixture._temp.path().join("destination-app");private_fs::create_directory(&app).unwrap();let app=app.canonicalize().unwrap();
        private_fs::create_directory(&app.join("tool-runtime")).unwrap();private_fs::create_directory(&app.join("tool-runtime/chats")).unwrap();
        let copied=app.join("tool-runtime/chats").join(fixture.chat.conversation_id.to_string());copy_tree(&original,&copied);
        let project=fixture._temp.path().join("destination-project");copy_tree(&fixture.source,&project);let project=project.canonicalize().unwrap();
        let key=app.join("device-import-authority.key");let mut output=private_fs::create_file(&key,false).unwrap();output.write_all(&[7;64]).unwrap();drop(output);
        let mut chat=fixture.chat.clone();chat.host_id="destination-device".into();
        match &mut chat.target{ChatTarget::Project{root,..}=>*root=project.clone(),ChatTarget::General{working_directory,..}=>*working_directory=project.clone()};
        chat.core_binding=Some(crate::owner_ui_registry::CoreBinding{conversation_id:chat.conversation_id,source_project_id:chat.target.source_project_id(),session:Some(scope.clone())});
        let mut relocation=crate::service::DeviceRelocation{version:1,transfer_id:uuid::Uuid::now_v7().to_string(),manifest_sha256:Sha256Digest::hash(b"explicit selected fixture bundle"),source_state_root:fixture.app.clone(),owner_key:key,authentication:Sha256Digest::from_bytes([0;32]),source_chat:fixture.chat.clone(),destination_chat:chat.clone(),destination_state_root:app.clone(),imported_at_ms:T+1,destination_grant_id:WorkspaceGrantId::new(),mode:"handoff".into()};
        relocation.publish(&copied).unwrap();
        let destination_queue=copied.join("owner-prompts.sqlite");
        let mut destination_boot=fixture.boot.clone();*destination_boot.last_mut().unwrap()^=1;
        let mut resumed=NativeChatSession::open(NativeChatOpenRequest{desktop_state_root:&app,chat:&chat,config_template:&fixture.config,logical_profile_id:fixture.logical,selected_profile:&fixture.model,behavior_profile:&fixture.behavior,owner_access:OwnerAccessMode::Full,owner_intent:DesktopOwnerIntent::Ordinary,first_message:None,host:NativeHostObservation{execution_host_id:&chat.host_id,boot_observation:&destination_boot},now_ms:T+2,observed_at:"2026-12-06T12:00:00Z",remaining_attempts:100,approved_capabilities:&fixture.capabilities}).unwrap();
        let historical_vault=resumed.platform.layout().tool_runtime.join("credentials.sqlite3");let destination_vault=resumed.platform.credential_vault_path().unwrap();
        assert_ne!(destination_vault,historical_vault);assert!(!destination_vault.exists());assert_eq!(fs::read(&historical_vault).unwrap(),original_vault_bytes);
        let destination_key=app.join("destination-device-vault.key");assert!(!destination_key.exists());
        let destination_provider=crate::native_worker_vault::NativeWorkerVault::select(crate::native_worker_vault::NativeVaultSelection::OwnerPrivateFile{platform_identity_sha256:Sha256Digest::hash(b"destination device vault fixture"),path:destination_key}).unwrap();
        assert!(destination_provider.opening(historical_vault.exists()).is_err(),"foreign existing ciphertext must never initialize a new master key");
        let crate::platform::CumulativeCredentialVaultOpening::Create(key)=destination_provider.opening(destination_vault.exists()).unwrap() else{panic!("new destination namespace")};
        drop(local_ai_vault::CredentialVault::create_with_key(&destination_vault,key).unwrap());
        let crate::platform::CumulativeCredentialVaultOpening::Open(key)=destination_provider.opening(destination_vault.exists()).unwrap() else{panic!("same destination namespace reopens")};
        drop(local_ai_vault::CredentialVault::open_with_key(&destination_vault,key).unwrap());assert_eq!(resumed.platform.credential_vault_path().unwrap(),destination_vault);
        assert_eq!(fs::read(&historical_vault).unwrap(),original_vault_bytes);assert!(!app.join("source-device-vault.key").exists());
        assert_eq!(resumed.context.session().task_id,scope.task_id);assert_eq!(resumed.context.session().workbench_id,scope.workbench_id);
        assert_eq!(resumed.platform.memory().active_goal_plan(scope.task_id).unwrap().goal.goal_id,goal);
        assert_eq!(resumed.context.host_id(),"destination-device");assert_eq!(resumed.context.target().root(),project);
        assert_eq!(fs::read(copied.join(RECORD)).unwrap(),bootstrap);
        let NativeLeaseReadiness::Reconciliation{lease,..}=&resumed.lease else{panic!("A changed execution host boot must retain exact resource reconciliation")};
        let old_lease=lease.lease_id;
        let state=resumed.reconcile_worker_episode(old_lease,NativeHostObservation{execution_host_id:&chat.host_id,boot_observation:&destination_boot},&[],T+3).unwrap();
        assert!(matches!(state,NativeLeaseReadiness::Ready{..}));
        resumed.platform.resume_desktop_task(&resumed.context,T+4).unwrap();
        let mut destination_scope=source_activity_scope;destination_scope.host_id=chat.host_id.clone();destination_scope.session_id=SessionId::new();
        let historic=crate::native_activity::NativeActivityStore::open_existing(&copied,destination_scope.clone(),resumed.platform.evidence()).unwrap();
        assert_eq!(historic.recorded_chat_capture(capture_ordinal).unwrap().0,captured);drop(historic);
        let activity=crate::native_activity::NativeActivityStore::open(&copied,destination_scope,resumed.platform.evidence()).unwrap();
        assert_eq!(activity.recorded_chat_capture(capture_ordinal).unwrap().0,captured);
        assert_eq!(activity.captures_for_turns(&std::collections::BTreeSet::from([capture_turn])).unwrap()[&capture_turn].len(),1);
        #[cfg(windows)] assert!(activity.live_process_work().unwrap().is_empty());drop(activity);
        let inbox=crate::native_prompt_inbox::NativePromptInbox::open(&destination_queue,&copied,&chat,scope.task_id,&fixture.first.owner_iana_zone,T).unwrap();
        inbox.acknowledge_initial(&fixture.first.request_id,&resumed.intake).unwrap();
        let selected=inbox.poll_boundary().unwrap().unwrap();
        assert_eq!(serde_json::to_value(&selected).unwrap(),serde_json::to_value(&source_prepared).unwrap(),"Prepared owner followup identity and pending media references survive relocation");
        let receipt=resumed.platform.ingest_owner_followup(&selected.request).unwrap();inbox.acknowledge_admitted(&selected,&receipt).unwrap();
        let replay=resumed.platform.ingest_owner_followup(&selected.request).unwrap();assert_eq!(serde_json::to_value(&receipt).unwrap(),serde_json::to_value(&replay).unwrap());
        inbox.acknowledge_admitted(&selected,&replay).unwrap();assert!(inbox.poll_boundary().unwrap().is_none());
        let uploads=crate::native_attachments::AttachmentStore::open(&copied,&chat).unwrap();let(_,mut image)=uploads.open_payload(&capture_id).unwrap();let mut actual=Vec::new();image.read_to_end(&mut actual).unwrap();assert_eq!(actual,captured);
        assert_eq!(messages(&resumed),2,"The original prompt must not be admitted twice");
        drop(uploads);drop(inbox);drop(resumed);
        assert_eq!(fs::read(original.join(RECORD)).unwrap(),bootstrap);
        let authority=copied.join("core/device-platform-relocation.json");
        let mut tampered:Value=serde_json::from_slice(&fs::read(&authority).unwrap()).unwrap();
        tampered["authentication"]=json!(Sha256Digest::hash(b"forged edited destination binding"));
        fs::write(&authority,serde_json::to_vec(&tampered).unwrap()).unwrap();
        let mut config=fixture.config.clone();config.state.directory=copied.join("core");
        assert!(matches!(CumulativePlatform::open_owner_monitored(&config,T+5),Err(CumulativePlatformError::InvalidOwnerAuthority)));
    }

}
