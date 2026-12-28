//! Recoverable owner-job orchestration. Every trial uses the ordinary saved
//! native chat/foreground; installation or readiness alone cannot admit it.
use super::*;
use crate::{native_chat_startup::{NativeModelVariant,NativeStartupScope},native_launch_authority::{NativeLaunchSelection,qualification::NativeQualificationPermit},native_chat_worker::NativeWorkerPhase,owner_ui_registry::{ChatRecord,NewChat,SelectTarget},service::{NativeServiceProcessReceipt,NativeServiceReadinessReceipt}};
use super::super::qualification_model as model;
use local_ai_host::filesystem::Root;
use local_ai_model::{UnixSseClient,ConnectorSseClientConfig,UnixSseLimits};
use std::{net::{SocketAddr,TcpListener},time::Duration};
#[path="connector_admission.rs"]
mod admission;
#[path="connector_owner_readiness.rs"]
mod owner_readiness;

#[derive(Default)]
pub(super) struct Runtime {tunnel:Option<NativeSshTunnel>}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    id:String,config_hash:Sha256Digest,context:u32,gpu:String,proposed:bool,chat_id:String,request_id:String,
    /// Retained before first creation, and when an existing exact row is seen.
    /// Absence afterward is ambiguous/removal, never authority to recreate it.
    #[serde(default)] creation_started:bool,
    #[serde(default)] variant:Option<NativeModelVariant>,
    #[serde(default)] submitted:bool,
    #[serde(default)] verified:Option<TrialProof>,
}
// Only the first automatic slot lacks an owner-selected role. Existing rows
// bypass this constructor and retain their explicit Worker/Manager/Unassigned.
fn new_setup_slot_record(slot:&Slot,connection_id:&Value,profile:&str)->Value {
    json!({"id":slot.id,"connection_id":connection_id,"gpu":slot.gpu,"profile":profile,"context_tokens":slot.context,"role":"worker","temporary":false})
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version:u16,intent_sha256:Sha256Digest,artifact_operation:String,
    pool_id:String,configuration:Value,address:SocketAddr,nonce:String,slots:Vec<Slot>,
    #[serde(default)] artifact_requested:bool,
    #[serde(default)] artifact_receipt:Option<NativeSupportingEvidence>,
    #[serde(default)] start_requested:bool,
    #[serde(default)] process:Option<NativeServiceProcessReceipt>,
    #[serde(default)] readiness:Option<NativeServiceReadinessReceipt>,
    #[serde(default)] runtime_source:Option<NativeSupportingEvidence>,
    #[serde(default)] minimum_free_mib:Option<u64>,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TrialProof {
    agent_id:String,config_hash:Sha256Digest,chat_id:String,conversation_id:local_ai_core::ConversationId,
    task_id:local_ai_core::TaskId,model_turn_id:local_ai_core::ModelTurnId,
    checkpoint_sha256:Sha256Digest,session_sha256:Sha256Digest,output:NativeSupportingEvidence,
    variant_id:Sha256Digest,permit:NativeSupportingEvidence,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    version:u16,scope:NativeStartupScope,intent:NativeSupportingEvidence,job_id:String,operation_id:String,
    source_identity_sha256:Sha256Digest,connection_sha256:Sha256Digest,
    #[serde(default,skip_serializing_if="Option::is_none")] key_reference_sha256:Option<Sha256Digest>,
    source_commit:String,minimum_free_mib:u64,process:NativeServiceProcessReceipt,
    trials:Vec<TrialProof>,admitted_variants:Vec<NativeModelVariant>,
}
pub(super) fn connector_root(owner:&OwnerApi,connection:&Value)->io::Result<PathBuf>{
    let(_,root)=owner.native_control_roots().map_err(|(_,v)|error(v))?;
    if !matches!(connection["kind"].as_str(),Some("ssh"|"local")){return Err(error("Select the explicit native model-host connector"));}Ok(root)
}
fn read_plan(root:&Path)->io::Result<Option<Plan>>{
    read_private(root,"qualification.json")?.map(|bytes|serde_json::from_slice(&bytes).map_err(error)).transpose()
}
fn read_private(root:&Path,name:&str)->io::Result<Option<Vec<u8>>>{
    let directory=Root::open(root)?;if !private_fs::is_owner_private(directory.path())?{return Err(error("Qualification state requires private owner custody"));}
    let(mut file,before)=match directory.open_read(name){Ok(v)=>v,Err(local_ai_host::filesystem::OpenError::Io(e))if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(error(e))};
    if before.links!=1||before.size<1||before.size>16*1024*1024||!private_fs::is_owner_private(&directory.path().join(name))?{return Err(error("Qualification state custody or size changed"));}
    let mut bytes=vec![];Read::by_ref(&mut file).take(16*1024*1024+1).read_to_end(&mut bytes)?;if file_state(&file)?!=before{return Err(error("Qualification state changed while observed"));}Ok(Some(bytes))
}
fn save(root:&Path,plan:&Plan)->io::Result<()>{publish(root,"qualification.json",plan,false).map(|_|())}
fn cancelled(root:&Path)->io::Result<bool>{
    let value:Value=serde_json::from_slice(&read_private(root,"progress.json")?.ok_or_else(||error("Owner job progress is absent"))?)?;Ok(value["cancel_requested"]==true)
}
fn retained_job_scope(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<Arc<OwnerApi>>{
    if pinned(pin)?!=serde_json::to_vec(intent)?||pin.path!=root.join("intent.json"){return Err(error("Qualification intent custody changed"));}
    let owner=host.owner()?;
    if owner.host_id!=intent.parent_host_id||root!=owner.platform_root.join("native-connector-jobs").join(&intent.job_id){return Err(error("Qualification job belongs to another owner root"));}
    Ok(owner)
}
fn current(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<Arc<OwnerApi>>{
    let owner=retained_job_scope(host,intent,pin,root)?;
    let connection=crate::connectors::execute(&intent.connector_registry_root,&serde_json::to_vec(&json!({"action":"list"}))?).map_err(error)?;
    let row=connection["connections"].as_array().and_then(|r|r.iter().find(|r|r["id"]==intent.connection["id"])).ok_or_else(||error("Qualification connection was removed"))?;
    if crate::connectors::configuration_identity(row).map_err(error)?!=intent.connection_sha256{return Err(error("Qualification connection changed"));}
    if let Some(local)=&intent.source.local_transport {
        if intent.version!=2||intent.key_reference_sha256.is_some(){return Err(error("Local job cannot borrow SSH authority"));}local.verify_connection(row)?;
    }else {
        let key=connection["keys"].as_array().and_then(|r|r.iter().find(|r|r["id"]==row["configuration"]["key_id"])).ok_or_else(||error("Qualification key reference was removed"))?;
        if Some(digest(key)?)!=intent.key_reference_sha256{return Err(error("Qualification key reference changed"));}
    }Ok(owner)
}
fn slots(owner:&OwnerApi,intent:&NativeConnectorJobIntent,seed:&Seed)->io::Result<Vec<Slot>>{
    let view=crate::agents::inspect_readonly(&intent.agent_registry_root).map_err(error)?.unwrap_or_else(||json!({"agents":[]}));
    let mut selected=vec![];
    if intent.selected_slots.is_empty(){
        let gpu=seed.runtime_source["configuration"]["gpu"].as_u64().ok_or_else(||error("Accepted source CUDA allocation absent"))?;
        let prefix=if intent.source.local_transport.is_some(){"D"}else{"P"};
        let id=(1..100).map(|n|format!("{prefix}{n}")).find(|id|!view["agents"].as_array().is_some_and(|rows|rows.iter().any(|r|r["id"]==*id))).ok_or_else(||error("No free short slot ID; select an existing slot"))?;
        let gpu=gpu.to_string();
        let hash=Sha256Digest::hash(json!([id,intent.connection["id"],gpu,seed.agent.model.profile_id,seed.agent.model.context_tokens]).to_string().as_bytes());
        selected.push((id,hash,seed.agent.model.context_tokens,gpu,true));
    }else{
        for slot in &intent.selected_slots {
            let row=view["agents"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==slot.id)).ok_or_else(||error("Selected qualification slot was removed"))?;
            if row["config_hash"]!=json!(slot.config_hash)||row["connection_id"]!=intent.connection["id"]||row["profile"]!=seed.agent.model.profile_id{return Err(error("Selected qualification slot configuration changed"));}
            let context=row["context_tokens"].as_u64().and_then(|n|u32::try_from(n).ok()).ok_or_else(||error("Selected context is absent"))?;
            selected.push((slot.id.clone(),slot.config_hash,context,row["gpu"].as_str().ok_or_else(||error("Selected GPU absent"))?.into(),false));
        }
    }
    if owner.host_id!=intent.parent_host_id{return Err(error("Qualification host changed"));}
    Ok(selected.into_iter().map(|(id,config_hash,context,gpu,proposed)|Slot{id,config_hash,context,gpu,proposed,creation_started:false,chat_id:uuid::Uuid::new_v4().to_string(),request_id:uuid::Uuid::new_v4().to_string(),variant:None,submitted:false,verified:None}).collect())
}
fn plan(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path,seed:&Seed)->io::Result<Plan>{
    if let Some(plan)=read_plan(root)?{if plan.version!=1||plan.intent_sha256!=pin.sha256{return Err(error("Qualification plan belongs to another retained job"));}return Ok(plan);}
    let owner=host.owner()?;let slots=slots(&owner,intent,seed)?;
    let contexts=slots.iter().map(|s|s.context).collect::<Vec<_>>();
    let ceiling=seed.registration["profile"]["context_ceiling"].as_u64().and_then(|n|u32::try_from(n).ok()).ok_or_else(||error("Accepted model context ceiling absent"))?;
    let gpu=slots[0].gpu.parse::<u32>().map_err(error)?;
    if slots.iter().any(|s|s.gpu!=slots[0].gpu){return Err(error("Select one accepted shared-engine GPU cohort per qualification job"));}
    let configuration=model::allocation(&seed.runtime_source,&contexts,Some(gpu),ceiling)?;
    let address=if let Some(local)=&intent.source.local_transport {local.connector_address}else if intent.source.component_transport.is_some(){seed.recipe.connector_address}else{let socket=TcpListener::bind("127.0.0.1:0")?;let address=socket.local_addr()?;drop(socket);address};
    // Tool/UI source revisions do not change the loaded weights or engine.
    // Pool reuse follows exact engine artifacts and allocation, not the full
    // platform manifest (which would duplicate weights after ordinary fixes).
    let engine_source=digest(&(intent.source.model_registration.sha256,&seed.runtime_source["runtime_binary_sha256"],&seed.runtime_source["chat_template_sha256"]))?;
    let plan=Plan{version:1,intent_sha256:pin.sha256,artifact_operation:uuid::Uuid::new_v4().to_string(),pool_id:model::pool_id(engine_source,&configuration)?,configuration,address,nonce:uuid::Uuid::new_v4().to_string(),slots,artifact_requested:false,artifact_receipt:None,start_requested:false,process:None,readiness:None,runtime_source:None,minimum_free_mib:None};
    publish(root,"qualification.json",&plan,true)?;Ok(plan)
}
fn raw(root:&Path,bytes:&[u8])->io::Result<NativeSupportingEvidence>{
    let sha=Sha256Digest::hash(bytes);let name=format!("artifact-{sha}.json");let directory=Root::open(root)?;
    if directory.path().join(&name).try_exists()?{let pin=NativeSupportingEvidence{path:directory.path().join(name),sha256:sha};pinned(&pin)?;return Ok(pin);}
    crate::private_state::atomic_new(&directory,&name,bytes)?;Ok(NativeSupportingEvidence{path:directory.path().join(name),sha256:sha})
}
fn rpc_error((_,value):(u16,Value))->io::Error{error(value["error"].as_str().unwrap_or("Bounded model-host observation failed"))}
fn pending(message:&str)->NativeConnectorQualificationObservation{NativeConnectorQualificationObservation::Pending{detail:json!({"message":message,"full_platform_verified":false})}}
fn may_create_slot(slot:&Slot,work_started:bool)->bool {
    slot.proposed&&!slot.creation_started&&!slot.submitted&&slot.variant.is_none()&&slot.verified.is_none()&&!work_started
}
fn unused_setup_model(purpose:&NativeQualificationPurpose,plan:&Plan)->bool {
    matches!(purpose,NativeQualificationPurpose::Setup) && !plan.start_requested
        && plan.process.is_none() && plan.readiness.is_none() && plan.runtime_source.is_none()
        && plan.slots.iter().all(|slot| !slot.submitted && slot.variant.is_none() && slot.verified.is_none())
}
fn reject_model_failure(observed:&Value,pool:&str,operation:&str,retained_model_work:bool)->io::Result<()> {
    // A fresh owner setup may replace a fully stopped older generation.
    // Retain its failure, but do not treat it as this new operation failing.
    if !retained_model_work && observed["service_live"]==false && observed["spawn_unresolved"]==false
        && observed["service_owner"]["operation_id"].as_str().is_some_and(|old|old!=operation) {return Ok(());}
    if let Some(failure)=observed.get("failure").filter(|value|!value.is_null()) {
        let detail=failure["error"].as_str().map(str::to_owned).unwrap_or_else(||failure.to_string()).chars().take(1200).collect::<String>();
        return Err(error(format!("Exact model generation failed in pool {pool}: {detail}; retained evidence requires reconciliation, not an automatic restart")));
    }
    Ok(())
}
pub(super) fn restore_pending_fence(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<()> {
    if read_private(root,"owner-ready.json")?.is_some() {
        let state=crate::connectors::execute(&intent.connector_registry_root,&serde_json::to_vec(&json!({"action":"job_get","id":intent.job_id}))?).map_err(error)?;
        if state["phase"]=="ready" {
            if intent.source.local_transport.is_none() && !cancelled(root)? {advance(host,intent,pin,root)?;}
            return Ok(());
        }
    }
    let Some(local)=&intent.source.local_transport else {
        // An explicit Resume of a completed SSH setup reconnects its retained
        // tunnel and admission; it must never resubmit a completed trial.
        if intent.source.component_transport.is_none() && !cancelled(root)? {
            let state=crate::connectors::execute(&intent.connector_registry_root,&serde_json::to_vec(&json!({"action":"job_get","id":intent.job_id}))?).map_err(error)?;
            if state["phase"]=="ready" {
                let plan=read_plan(root)?.ok_or_else(||error("Completed remote plan absent"))?;
                if plan.slots.is_empty()||plan.slots.iter().any(|s|s.verified.is_none())||read_private(root,"qualification-proof.json")?.is_none(){return Err(error("Completed remote trial proof absent; no work was replayed"));}
                match advance(host,intent,pin,root)? {
                    NativeConnectorQualificationObservation::Verified{..}=>{},
                    _=>return Err(error("The retained remote model is not ready; explicit setup recovery is required")),
                }
            }
        }
        return Ok(())
    };
    let owner=retained_job_scope(host,intent,pin,root)?;
    let plan=read_plan(root)?;
    let mut ids=intent.selected_slots.iter().map(|s|s.id.clone()).collect::<Vec<_>>();
    if let Some(plan)=&plan {
        if plan.version!=1||plan.intent_sha256!=pin.sha256||plan.address!=local.connector_address||plan.slots.is_empty()||plan.slots.len()>64 {return Err(error("Retained qualification fence plan changed its exact owner intent/connector"));}
        ids=plan.slots.iter().map(|s|s.id.clone()).collect();
        if let Some(bytes)=read_private(root,"qualification-proof.json")? {
            let proof:Proof=serde_json::from_slice(&bytes)?;
            if proof.intent.path!=pin.path||proof.intent.sha256!=pin.sha256||proof.job_id!=intent.job_id||proof.operation_id!=intent.operation_id||Some(&proof.process)!=plan.process.as_ref() {return Err(error("Pending completed proof differs from its retained qualification plan"));}
        }
        if let Some(bytes)=read_private(root,"local-admission-retirement.json")? {
            let value:Value=serde_json::from_slice(&bytes)?;
            let process=plan.process.as_ref().ok_or_else(||error("Retirement fence lacks its retained process identity"))?;
            if value["process_sha256"]!=json!(digest(&serde_json::to_value(process)?)?)||value["operation_id"]!=intent.operation_id||value["observation"]["stopped"]!=true||value["observation"]["service_live"]!=false||value["observation"]["spawn_unresolved"]!=false {return Err(error("Pending qualification retirement is not exact and settled"));}
        }
    }
    let actor=owner.agent_activation_service().ok_or_else(||error("Restore the existing lifecycle actor before connector job recovery"))?;
    actor.fence_pending_qualification_job(&intent.job_id,&ids,local.connector_address)
}

pub(super) fn advance(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<NativeConnectorQualificationObservation>{
    let owner=current(host,intent,pin,root)?;if cancelled(root)?{return Err(error("Owner cancelled this qualification"));}
    let seed=host.seed(&intent.source)?;let mut plan=plan(host,intent,pin,root,&seed)?;
    // The immutable plan precedes creation. Recovery adopts only the exact
    // planned configuration; it never silently creates a second short slot.
    let completed_proof=read_private(root,"qualification-proof.json")?;
    if matches!(intent.purpose,NativeQualificationPurpose::Setup) {
        if let Some(ready)=owner_readiness::restore(host,&owner,intent,root,&plan)? {return Ok(ready);}
    }
    // Reconnecting an already measured allocation needs live process/artifact
    // identity, not another scan of its growing verbose inference log.
    let inspect_allocation = completed_proof.is_none()
        || matches!(intent.purpose, NativeQualificationPurpose::Capacity);
    for index in 0..plan.slots.len(){
        let slot=&plan.slots[index];
        let view=crate::agents::inspect_readonly(&intent.agent_registry_root).map_err(error)?.unwrap_or_else(||json!({"agents":[]}));
        if let Some(row)=view["agents"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==slot.id)){
            if row["config_hash"]!=json!(slot.config_hash){return Err(error("The planned trial slot was changed by its owner"));}
        }else if may_create_slot(slot,plan.artifact_requested||plan.artifact_receipt.is_some()||plan.start_requested||completed_proof.is_some()) {
            // Intent precedes the effect. If interrupted in the tiny gap, an
            // absent row needs reconciliation rather than guessing that the
            // owner did not remove a successfully created slot.
            plan.slots[index].creation_started=true;save(root,&plan)?;
            let slot=&plan.slots[index];
            crate::agents::create_slot_if_absent(&intent.agent_registry_root,new_setup_slot_record(slot,&intent.connection["id"],&seed.agent.model.profile_id)).map_err(error)?;
        }else{return Err(error("The qualification slot was removed or its creation is unsettled; it will not be recreated"));}
        if !plan.slots[index].creation_started {plan.slots[index].creation_started=true;save(root,&plan)?;}
    }
    // The full proof is the durable trial boundary. Retirement deliberately
    // stops that engine, so recovery must consume it before requiring a live
    // model and must never submit a second trial to recover publication.
    if intent.source.local_transport.is_some() {
        if let Some(bytes)=completed_proof {
            let proof_pin=NativeSupportingEvidence{path:root.join("qualification-proof.json"),sha256:Sha256Digest::hash(&bytes)};
            let proof:Proof=serde_json::from_slice(&bytes)?;
            verify(host,intent,pin,&proof_pin)?;
            if matches!(intent.purpose,NativeQualificationPurpose::Capacity){return settle_capacity(host,&owner,intent,root,&plan,&proof,&proof_pin);}
            if let Some(observation)=admission::admit(host,&owner,intent,pin,root,&seed,&plan,&proof,&proof_pin)? {return Ok(observation);}
            return Ok(NativeConnectorQualificationObservation::Verified{verification:proof_pin,successful_turn:proof.trials.len() as u64,profile_sha256:intent.source.model_registration.sha256});
        }
    }
    let runtime=host.runtime(&intent.job_id)?;let mut runtime=runtime.lock().map_err(error)?;
    if plan.artifact_receipt.is_none(){
        let observation=host.artifacts_call(intent,&plan.artifact_operation,false,false)?;
        if observation.state==super::super::job_transport::NativeRemoteSetupState::Absent {
            if cancelled(root)?{return Err(error("Owner cancelled before artifact verification"));}
            plan.artifact_requested=true;save(root,&plan)?;
            host.artifacts_call(intent,&plan.artifact_operation,true,false)?;
            return Ok(pending("Selecting existing downloaded model files using metadata; no payload scan"));
        }
        if observation.state!=super::super::job_transport::NativeRemoteSetupState::Settled{return Ok(pending("Waiting for the exact artifact verifier process to settle"));}
        let result=observation.result.ok_or_else(||error("Artifact verifier settled without a result"))?;
        let(bytes,_)=model::artifact_receipt_bytes(&result,&plan.artifact_operation,&intent.source.model_registration,&seed.registration)?;
        plan.artifact_receipt=Some(raw(root,&bytes)?);save(root,&plan)?;
    }
    let artifact=plan.artifact_receipt.as_ref().unwrap().clone();
    if intent.source.local_transport.is_some() {
        let actor=owner.agent_activation_service().ok_or_else(||error("Local qualification requires the existing lifecycle actor"))?;
        let ids=plan.slots.iter().map(|s|s.id.clone()).collect::<Vec<_>>();
        if actor.qualification_cleanup_pending(&ids,plan.address)? {return Ok(pending("Settling exact prior allocation cleanup before qualifying the saved draft"));}
        if plan.start_requested {actor.restore_qualification_fence(&ids,plan.address)?;} else {actor.retire_for_qualification(&ids,plan.address)?;}
    }
    let request=json!({"action":"status","pool_id":plan.pool_id,"gpu":plan.configuration["gpu"],"allocation":inspect_allocation,"artifact_receipt_sha256":artifact.sha256});
    let observed=host.model_call(intent,&request)?;
    reject_model_failure(&observed,&plan.pool_id,&intent.operation_id,!unused_setup_model(&intent.purpose,&plan))?;
    if observed["service_live"]!=true {
        if plan.start_requested{return Err(error("The retained model-start observation is absent; reconcile its exact process before restarting"));}
        if cancelled(root)?{return Err(error("Owner cancelled before model start"));}
        plan.start_requested=true;save(root,&plan)?;
        host.model_call(intent,&json!({"action":"start","pool_id":plan.pool_id,"operation_id":intent.operation_id,"configuration":plan.configuration,"artifact_receipt_sha256":artifact.sha256}))?;
        return Ok(pending("Loading the exact accepted model allocation"));
    }
    if observed["healthy"]!=true{return Ok(pending("Waiting for model readiness; no trial has been submitted"));}
    let loaded=model::verified_load_receipt(&observed,&plan.artifact_operation,&intent.source.model_registration,&seed.registration,artifact.sha256)?;
    let process=model::verify_observation(&seed.runtime_source,&seed.registration,&plan.configuration,&loaded,&observed)?;
    // Reuse the normal readiness observation for advisory allocation estimates.
    // This is metadata already returned by the running host, never a model scan
    // or another trial, and a missing planning record cannot block setup.
    let memory_observation=json!({
        "version":1,"connection_id":intent.connection["id"],
        "profile":seed.agent.model.profile_id,
        "source_identity_sha256":intent.source.source_identity_sha256,
        "pool_id":plan.pool_id,"configuration":plan.configuration,
        "observed_at_ms":jiff::Timestamp::now().as_millisecond(),
        "gpu":observed["gpu"],"kv_cache_mib":observed["kv_cache_mib"],
        "checkpoint_state_mib":observed["checkpoint_state_mib"],
        "identity":observed["identity"],"ram_mib":observed["ram_mib"]
    });
    if let Err(error)=publish(root,"memory-observation.json",&memory_observation,false) {
        eprintln!("Advisory memory observation could not be saved: {error}");
    }
    raw(root,loaded.bytes())?;
    plan.minimum_free_mib=Some(plan.minimum_free_mib.map_or(process.free_mib,|free|free.min(process.free_mib)));
    if matches!(intent.purpose,NativeQualificationPurpose::Capacity) {
        let selected=json!({"agents":plan.slots.iter().map(|slot|json!({"connection_id":intent.connection["id"],"gpu":slot.gpu})).collect::<Vec<_>>()});
        let reserve=super::super::jobs::native_capacity::reserve(&intent.agent_registry_root,&selected)?;
        if process.free_mib<reserve {save(root,&plan)?;return Err(error(format!("Capacity candidate observed {} MiB free below the owner-selected {} MiB reserve; not a hardware-maximum claim",process.free_mib,reserve)));}
    }
    let descriptor=digest(&(intent.source.source_identity_sha256,intent.connection_sha256,&plan.pool_id,&plan.configuration))?;
    let receipt=NativeServiceProcessReceipt{version:1,operation_id:process.launch_operation_id,service_id:plan.pool_id.clone(),descriptor_sha256:descriptor,engine_identity_sha256:digest(&seed.recipe.profile.identity)?,process_id:process.process_id,start_identity:format!("{}:{}",process.boot_id,process.start_ticks)};
    if plan.process.as_ref().is_some_and(|prior|prior!=&receipt){return Err(error("The model process generation changed; retained trial effects require same-task recovery"));}
    if intent.source.local_transport.is_none()&&intent.source.component_transport.is_none()&&runtime.tunnel.as_mut().map(|t|t.running().map_err(rpc_error)).transpose()?.unwrap_or(false)==false {
        runtime.tunnel=Some(NativeSshTunnel::open(&intent.connector_registry_root,intent.connection["id"].as_str().unwrap(),&intent.connection["configuration"],plan.address,process.service_port).map_err(rpc_error)?);
    }
    if plan.readiness.is_none(){
        let Some(ready)=readiness(plan.address,&seed.recipe.profile.model_alias,&receipt)? else{return Ok(pending("Waiting for the desktop-owned model connector tunnel"));};
        let generation=format!("native-qualification-{}",digest(&receipt)?);
        let source=publish(root,&format!("runtime-{}.json",digest(&receipt)?),&json!({"schema":"local-ai.native-qualified-runtime.v1","process":receipt,"identity":observed["identity"],"generation":generation}),true)?;
        plan.process=Some(receipt);plan.readiness=Some(ready);plan.runtime_source=Some(source);save(root,&plan)?;
    }
    // Publication/recovery may reconnect the tunnel through host.runtime().
    // Release this lease before handing off; the model process stays owned.
    drop(runtime);
    if matches!(intent.purpose,NativeQualificationPurpose::Setup) {return owner_readiness::finish(host,&owner,intent,root,&seed,&plan);}
    trial_step(host,&owner,intent,pin,root,&seed,&mut plan)
}
fn readiness(address:SocketAddr,alias:&str,process:&NativeServiceProcessReceipt)->io::Result<Option<NativeServiceReadinessReceipt>>{
    let mut client=UnixSseClient::new_connector(ConnectorSseClientConfig{address,request_timeout:Duration::from_secs(5),poll_interval:Duration::from_millis(25),limits:UnixSseLimits::default()}).map_err(error)?;
    let health=match client.get_json("/health",&mut||false){Ok(r)if r.status_code==200=>r, _=>return Ok(None)};
    let models=match client.get_json("/v1/models",&mut||false){Ok(r)if r.status_code==200=>r,_=>return Ok(None)};
    if !models.body["data"].as_array().is_some_and(|rows|rows.iter().any(|r|r["id"]==alias)){return Err(error("The ready endpoint reports a different model alias"));}
    Ok(Some(NativeServiceReadinessReceipt{version:1,descriptor_sha256:process.descriptor_sha256,process_sha256:digest(process)?,address,model_alias:alias.into(),health:health.body,models:models.body,observed_ms:jiff::Timestamp::now().as_millisecond()}))
}

fn trial_chat(owner:&OwnerApi,slot:&Slot)->io::Result<ChatRecord>{owner.refresh_worker_projection(&slot.chat_id)?;owner.registry.lock().map_err(error)?.chat(&slot.chat_id).map_err(error)}
fn create_trial(owner:&OwnerApi,intent:&NativeConnectorJobIntent,root:&Path,seed:&Seed,plan:&Plan,index:usize)->io::Result<NativeModelVariant>{
    let slot=&plan.slots[index];let binding=owner.chat_ingress().ok_or_else(||error("Complete native foreground is not connected"))?;
    let roster=owner.runtime_roster().ok_or_else(||error("Complete native startup roster is absent"))?;
    let main=verified_native_chat_manifest(roster.startup_source.as_ref().ok_or_else(||error("Original full startup pin is absent"))?,&owner.platform_root,&owner.host_id)?;
    let logical=main.agents.iter().find(|a|a.agent_id==binding.initial_agent_id).ok_or_else(||error("Original logical source agent is absent"))?;
    let projects=directory(&root.join("projects"))?;let project=directory(&projects.join(&slot.chat_id))?;
    {
        let mut registry=owner.registry.lock().map_err(error)?;
        if registry.chat(&slot.chat_id).is_err(){
            // Qualification is a General chat with a job-owned working folder;
            // it does not add disposable projects to the owner's sidebar.
            let input=json!({"nonce":plan.nonce,"rows":[{"amount_cents":1275},{"amount_cents":-225},{"amount_cents":4099},{"amount_cents":-149},{"amount_cents":600}]});
            let source=project.join("input.json");if source.exists(){if std::fs::read(&source)?!=serde_json::to_vec(&input)?{return Err(error("Initial qualification input changed before chat creation"));}}else{publish(&project,"input.json",&input,true)?;}
            registry.create_chat(NewChat{id:slot.chat_id.clone(),name:format!("Qualification · {} · {}",intent.job_id,slot.id),host_id:owner.host_id.clone(),agent_id:logical.agent_id.clone(),target:SelectTarget::General(project.clone()),conversation_id:None,model:Some(crate::owner_ui_registry::ModelProfileReference{context_tokens:slot.context,..seed.agent.model.clone()}),created_ms:jiff::Timestamp::now().as_millisecond()}).map_err(error)?;
        }
    }
    let chat=trial_chat(owner,slot)?;
    if owner.platform_root.join("native-model-selections").join(format!("chat-{}.json",chat.id)).try_exists()?{
        let selection=binding.coordinator.chat_model_selection(&chat)?;
        if let Some(NativeLaunchSelection::Qualification{permit})=&selection.variant.agent()?.launch_authority{
            let retained:NativeQualificationPermit=serde_json::from_slice(&pinned(permit)?)?;
            if retained.job_id==intent.job_id&&retained.operation_id==intent.operation_id&&retained.agent_id==slot.id&&retained.config_hash==slot.config_hash{return Ok(selection.variant);}
            return Err(error("Another qualification selection already owns this saved chat"));
        }
        return Err(error("The saved trial chat already has a different execution selection"));
    }
    let(resources,snapshot)=super::super::qualification_resources::snapshot(&owner.platform_root,&owner.host_id,&intent.job_id,&chat,&logical.resources)?;
    let ready=plan.readiness.as_ref().ok_or_else(||error("Actual model readiness is absent"))?;
    let ready_pin=publish(root,&format!("readiness-{}.json",digest(ready)?),ready,false)?;
    let mut recipe=seed.recipe.clone();recipe.profile.context_size=slot.context;recipe.attachment.context_size=slot.context;recipe.connector_address=plan.address;
    recipe.adapter.llama_cpp_slot=Some(index as u32);
    recipe.attachment.runtime_generation=format!("native-qualification-{}",digest(plan.process.as_ref().unwrap())?);
    recipe.attachment.inference_host_process_id=Some(plan.process.as_ref().unwrap().process_id);
    recipe.readiness_source=ready_pin;recipe.attachment.readiness_evidence_sha256=recipe.readiness_source.sha256;
    recipe.runtime_source=plan.runtime_source.as_ref().unwrap().clone();recipe.attachment.runtime_evidence_sha256=recipe.runtime_source.sha256;
    let recipe_pin=publish(root,&format!("recipe-{}.json",slot.id),&recipe,false)?;
    let mut agent=seed.agent.clone();agent.agent_id=slot.id.clone();agent.connection_id=Some(intent.connection["id"].as_str().unwrap().into());agent.model.context_tokens=slot.context;agent.inference_recipe=recipe_pin.clone();agent.resources=resources;
    // Freeze current desktop tools BEFORE issuing the exact qualification permit.
    // Existing trial variants above return unchanged, never overlay their pin.
    #[cfg(windows)] {
        let evidence=local_ai_store::EvidenceStore::open(owner.platform_root.join("native-startup-evidence")).map_err(error)?;
        agent.runtime_manifest=crate::native_desktop_tools::resolve(&owner.platform_root,&owner.host_id,&agent.runtime_manifest,&evidence)?.materialize(&owner.platform_root,&evidence)?;
    }
    let permit=NativeQualificationPermit{version:intent.version,purpose:intent.purpose.clone(),execution_host_id:owner.host_id.clone(),connector_registry_root:intent.connector_registry_root.clone(),agent_registry_root:intent.agent_registry_root.clone(),connection_id:intent.connection["id"].as_str().unwrap().into(),connection_sha256:intent.connection_sha256,key_reference_sha256:intent.key_reference_sha256,local_transport_identity:intent.source.local_transport.as_ref().map(|transport|transport.identity()).transpose()?,job_id:intent.job_id.clone(),operation_id:intent.operation_id.clone(),agent_id:slot.id.clone(),config_hash:slot.config_hash,model:agent.model.clone(),runtime_manifest:agent.runtime_manifest.clone(),inference_recipe:recipe_pin,behavior_profile_sha256:agent.behavior_profile.manifest_sha256,chat_id:slot.chat_id.clone(),target:chat.target.clone(),process:plan.process.as_ref().unwrap().clone(),readiness:ready.clone(),resource_snapshot:Some(snapshot)};
    agent.launch_authority=Some(NativeLaunchSelection::Qualification{permit:permit.retain(&root.join("permits"))?});
    let mut startup=seed.startup.clone();startup.setup_only=false;startup.agents=vec![agent.clone()];startup.defaults.initial_agent_id=agent.agent_id.clone();startup.defaults.initial_model=agent.model.clone();startup.defaults.connection_id=intent.connection["id"].as_str().unwrap().into();startup.defaults.general_working_directory=project;startup.agent_services.clear();startup.profile_catalog_sources.clear();
    let variant=NativeModelVariant{version:1,source_sha256:intent.source.startup_source.sha256,startup,source_agent_id:slot.id.clone()};
    binding.coordinator.install_qualification_selection(&chat,&logical.agent_id,&variant)?;Ok(variant)
}
fn trial_step(host:&NativeOwnerConnectorJobHost,owner:&Arc<OwnerApi>,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path,seed:&Seed,plan:&mut Plan)->io::Result<NativeConnectorQualificationObservation>{
    let binding=owner.chat_ingress().ok_or_else(||error("Normal native foreground is absent"))?;
    for index in 0..plan.slots.len(){
        if plan.slots[index].variant.is_none(){
            if cancelled(root)?{return Err(error("Owner cancelled before trial preparation"));}
            let variant=create_trial(owner,intent,root,seed,plan,index)?;plan.slots[index].variant=Some(variant);save(root,plan)?;
        }
        let slot=&plan.slots[index];
        if !slot.submitted{
            let body=serde_json::to_vec(&json!({"chat_id":slot.chat_id,"id":slot.request_id,"agent_id":binding.initial_agent_id,"create_goal":false,"text":"Read input.json in this project. Compute the signed integer sum of amount_cents and the number of rows. Write result.json as a JSON object with exactly the input nonce, row_count, and total_cents. Read the saved result back and verify the arithmetic independently. Do not launch background jobs or change files outside this project. Return the result and describe your verification."}))?;
            let(code,result)=owner.chat_control_guarded("POST","/api/messages",&body,||if cancelled(root).map_err(|e|(503,json!({"error":e.to_string()})))?{Err((409,json!({"error":"Owner cancelled this qualification"})))}else{Ok(())});
            if code!=200&&code!=202{return Err(error(format!("Normal qualification chat intake failed ({code}): {result}")));}
            plan.slots[index].submitted=true;save(root,plan)?;
        }
    }
    // All selected trials are submitted before waiting, so capacity uses real
    // overlapping native workers rather than repeated single-slot anecdotes.
    for index in 0..plan.slots.len(){
        if plan.slots[index].verified.is_some(){continue;}
        let slot=&plan.slots[index];let chat=trial_chat(owner,slot)?;
        let Some(snapshot)=binding.coordinator.snapshot(&chat)? else{
            let(code,value)=owner.chat_control_guarded("POST","/api/resume",&serde_json::to_vec(&json!({"chat_id":chat.id}))?,||if cancelled(root).map_err(|e|(503,json!({"error":e.to_string()})))?{Err((409,json!({"error":"Qualification cancelled"})))}else{Ok(())});
            if code!=200{return Err(error(format!("Same-task qualification resume failed ({code}): {value}")));}return Ok(pending("Resuming the exact saved qualification task"));
        };
        if let Some(message)=snapshot.last_start_error{return Err(error(message));}
        let Some(status)=snapshot.worker else{return Ok(pending("Preparing the normal complete native trial"));};
        if let Some(message)=status.error{return Err(error(format!("Qualification worker needs reconciliation: {message}")));}
        if status.phase!=NativeWorkerPhase::WaitingOwner&&status.phase!=NativeWorkerPhase::Stopped{return Ok(pending("The full native qualification task is still working"));}
        if status.last_model_turn.is_none(){return Err(error("Qualification settled without an actual model turn"));}
        // Stop only this job's saved chat, under the same short lifecycle gate.
        {let _gate=owner.ingress_gate.lock().map_err(error)?;binding.coordinator.stop(&chat)?;}
        let snapshot=binding.coordinator.snapshot(&chat)?.ok_or_else(||error("Stopped qualification worker observation is absent"))?;
        if snapshot.preparing||snapshot.thread.as_ref().is_some_and(|t|matches!(t.thread_state,crate::native_chat_dispatch::ThreadState::Starting|crate::native_chat_dispatch::ThreadState::Running)){return Ok(pending("Settling the exact qualification worker and its retained effects"));}
        let chat=trial_chat(owner,slot)?;let(task,checkpoint,session)=owner.settled_takeover_boundary(&chat)?;
        let output=check_output(&chat,&plan.nonce)?;
        let variant=slot.variant.as_ref().unwrap();let Some(NativeLaunchSelection::Qualification{permit})=&variant.agent()?.launch_authority else{return Err(error("Trial permit is absent"));};
        let proof=TrialProof{agent_id:slot.id.clone(),config_hash:slot.config_hash,chat_id:chat.id,conversation_id:chat.conversation_id,task_id:task,model_turn_id:status.last_model_turn.unwrap(),checkpoint_sha256:checkpoint,session_sha256:session,output,variant_id:variant.identity()?,permit:permit.clone()};
        plan.slots[index].verified=Some(proof);save(root,plan)?;
    }
    let mut admitted=vec![];
    for slot in &plan.slots{
        let mut variant=slot.variant.clone().unwrap();let agent=variant.startup.agents.iter_mut().find(|a|a.agent_id==slot.id).unwrap();
        agent.launch_authority=Some(NativeLaunchSelection::Registered{registry_root:intent.agent_registry_root.clone(),agent_id:slot.id.clone(),expected_config_hash:slot.config_hash});
        // New ordinary chats use the original owner resources. Trial histories
        // retain their frozen copied resources and immutable qualification pin.
        agent.resources=seed.agent.resources.clone();admitted.push(variant);
    }
    let proof=Proof{version:intent.version,scope:seed.startup.scope,intent:pin.clone(),job_id:intent.job_id.clone(),operation_id:intent.operation_id.clone(),source_identity_sha256:intent.source.source_identity_sha256,connection_sha256:intent.connection_sha256,key_reference_sha256:intent.key_reference_sha256,source_commit:intent.source.source_commit.clone(),minimum_free_mib:plan.minimum_free_mib.ok_or_else(||error("Actual reserve observation absent"))?,process:plan.process.as_ref().unwrap().clone(),trials:plan.slots.iter().map(|s|s.verified.clone().unwrap()).collect(),admitted_variants:admitted};
    let proof_pin=publish(root,"qualification-proof.json",&proof,false)?;
    verify(host,intent,pin,&proof_pin)?;
    if cancelled(root)?{return Err(error("Owner cancelled before qualification admission"));}
    if matches!(intent.purpose,NativeQualificationPurpose::Capacity){return settle_capacity(host,owner,intent,root,plan,&proof,&proof_pin);}
    if intent.source.local_transport.is_some() {
        if let Some(observation)=admission::admit(host,&owner,intent,pin,root,seed,plan,&proof,&proof_pin)? {return Ok(observation);}
        return Ok(NativeConnectorQualificationObservation::Verified{verification:proof_pin,successful_turn:proof.trials.len() as u64,profile_sha256:intent.source.model_registration.sha256});
    }
    crate::agents::execute(&intent.agent_registry_root,&serde_json::to_vec(&json!({"action":"verify","ids":plan.slots.iter().map(|s|&s.id).collect::<Vec<_>>(),"evidence":proof_pin.path,"min_free_mib":proof.minimum_free_mib,"successful_turns":proof.trials.len(),"source_commit":proof.source_commit,"runtime_fingerprints":[seed.recipe.profile.expected_system_fingerprint]}))?).map_err(error)?;
    for variant in &proof.admitted_variants{binding.coordinator.admit_qualification_variant(variant,&proof_pin)?;}
    Ok(NativeConnectorQualificationObservation::Verified{verification:proof_pin,successful_turn:proof.trials.len() as u64,profile_sha256:intent.source.model_registration.sha256})
}
// Capacity measurement stops its exact test generation but does not publish
// a catalog/preference/enable decision before the owner's explicit choice.
fn settle_capacity(host:&NativeOwnerConnectorJobHost,owner:&OwnerApi,intent:&NativeConnectorJobIntent,root:&Path,plan:&Plan,proof:&Proof,pin:&NativeSupportingEvidence)->io::Result<NativeConnectorQualificationObservation>{
    let process=plan.process.as_ref().ok_or_else(||error("Capacity process proof absent"))?;
    if process.operation_id!=intent.operation_id{return Err(error("Capacity cannot retire another owner's warm generation"));}
    if admission::retire_qualified(root,&plan.pool_id,process,|request|host.model_call(intent,request))?.is_none(){return Ok(pending("Settling exact capacity generation before offering a measured choice"));}
    if let Some(actor)=owner.agent_activation_service(){actor.release_qualification_fence(&plan.slots.iter().map(|s|s.id.clone()).collect::<Vec<_>>(),plan.address)?;actor.release_pending_qualification_job(&intent.job_id)?;}
    Ok(NativeConnectorQualificationObservation::Verified{verification:pin.clone(),successful_turn:proof.trials.len() as u64,profile_sha256:intent.source.model_registration.sha256})
}
pub(super) fn admit_capacity_choice(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,proof_pin:&NativeSupportingEvidence)->io::Result<()> {
    if !matches!(intent.purpose,NativeQualificationPurpose::Capacity){return Err(error("Owner choice requires an actual capacity job"));}
    verify(host,intent,pin,proof_pin)?;let root=pin.path.parent().ok_or_else(||error("Capacity job root absent"))?;let owner=current(host,intent,pin,root)?;let seed=host.seed(&intent.source)?;
    let plan=read_plan(root)?.ok_or_else(||error("Measured capacity plan absent"))?;let proof:Proof=serde_json::from_slice(&pinned(proof_pin)?)?;
    if intent.source.local_transport.is_some(){if admission::admit(host,&owner,intent,pin,root,&seed,&plan,&proof,proof_pin)?.is_some(){return Err(error("Capacity publication is still settling; retry this same choice"));}return Ok(());}
    crate::agents::execute(&intent.agent_registry_root,&serde_json::to_vec(&json!({"action":"verify","ids":plan.slots.iter().map(|s|&s.id).collect::<Vec<_>>(),"evidence":proof_pin.path,"min_free_mib":proof.minimum_free_mib,"successful_turns":proof.trials.len(),"source_commit":proof.source_commit,"runtime_fingerprints":[seed.recipe.profile.expected_system_fingerprint]}))?).map_err(error)?;
    let binding=owner.chat_ingress().ok_or_else(||error("Native foreground unavailable"))?;for variant in &proof.admitted_variants{binding.coordinator.admit_qualification_variant(variant,proof_pin)?;}Ok(())
}
fn check_output(chat:&ChatRecord,nonce:&str)->io::Result<NativeSupportingEvidence>{
    let root=Root::open(chat.target.root())?;let(mut file,before)=root.open_read("result.json").map_err(error)?;
    if before.links!=1||before.size<1||before.size>16*1024{return Err(error("Qualification output custody/size changed"));}
    let mut bytes=vec![];Read::by_ref(&mut file).take(16*1024+1).read_to_end(&mut bytes)?;
    let result:Value=serde_json::from_slice(&bytes)?;
    if file_state(&file)?!=before||result!=json!({"nonce":nonce,"row_count":5,"total_cents":5600}){return Err(error("Independent qualification arithmetic/file verification failed"));}
    Ok(NativeSupportingEvidence{path:root.path().join("result.json"),sha256:Sha256Digest::hash(&bytes)})
}
pub(super) fn verify(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,proof_pin:&NativeSupportingEvidence)->io::Result<()>{
    let root=pin.path.parent().ok_or_else(||error("Qualification job root absent"))?;let owner=current(host,intent,pin,root)?;
    let proof:Proof=serde_json::from_slice(&pinned(proof_pin)?)?;let plan=read_plan(root)?.ok_or_else(||error("Qualification plan absent"))?;
    if proof.version!=intent.version||proof.scope!=host.seed(&intent.source)?.startup.scope||proof.intent.sha256!=pin.sha256||proof.intent.path!=pin.path||proof.job_id!=intent.job_id||proof.operation_id!=intent.operation_id||proof.source_identity_sha256!=intent.source.source_identity_sha256||proof.connection_sha256!=intent.connection_sha256||proof.key_reference_sha256!=intent.key_reference_sha256||proof.source_commit!=intent.source.source_commit||proof.process!=*plan.process.as_ref().ok_or_else(||error("Process proof absent"))?||proof.trials.len()!=plan.slots.len()||proof.admitted_variants.len()!=plan.slots.len()||proof.trials.is_empty(){return Err(error("Qualification proof belongs to another source/job/topology"));}
    for(slot,trial)in plan.slots.iter().zip(&proof.trials){
        if trial.agent_id!=slot.id||trial.config_hash!=slot.config_hash||trial.chat_id!=slot.chat_id||slot.verified.as_ref().map(digest).transpose()?!=Some(digest(trial)?){return Err(error("Qualification trial lineage changed"));}
        let chat=trial_chat(&owner,slot)?;let(task,checkpoint,session)=owner.settled_takeover_boundary(&chat)?;
        if task!=trial.task_id||checkpoint!=trial.checkpoint_sha256||session!=trial.session_sha256||chat.conversation_id!=trial.conversation_id||check_output(&chat,&plan.nonce)?.sha256!=trial.output.sha256{return Err(error("Retained Core/output evidence changed after qualification"));}
        let variant=slot.variant.as_ref().unwrap();if variant.identity()?!=trial.variant_id{return Err(error("Qualified full variant changed"));}
        pinned(&trial.permit)?;
    }
    Ok(())
}
pub(super) fn interrupt(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<()>{
    // Local Stop must remain possible even after the owner removes a connector
    // or its credential. Remote cleanup can then retain its unresolved state.
    let owner=retained_job_scope(host,intent,pin,root)?;let Some(plan)=read_plan(root)? else{return Ok(());};
    let Some(binding)=owner.chat_ingress()else{return Err(error("Native qualification control is absent"));};
    let _gate=owner.ingress_gate.lock().map_err(error)?;
    for slot in &plan.slots{if let Ok(chat)=owner.registry.lock().map_err(error)?.chat(&slot.chat_id){binding.coordinator.stop(&chat)?;}}Ok(())
}
pub(super) fn cancel(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<bool>{
    interrupt(host,intent,pin,root)?;let Some(plan)=read_plan(root)?else{
        if let Some(actor)=host.owner()?.agent_activation_service(){actor.release_pending_qualification_job(&intent.job_id)?;}
        return Ok(true);
    };let owner=host.owner()?;
    let cancelled_start=host.model_call(intent,&json!({"action":"cancel_start","pool_id":plan.pool_id,"operation_id":intent.operation_id}))?;
    publish(root,"model-cancel-observation.json",&cancelled_start,false)?;
    if cancelled_start["spawn_unresolved"]==true{return Ok(false);}
    let artifact=host.artifacts_call(intent,&plan.artifact_operation,false,true)?;
    if !matches!(artifact.state,super::super::job_transport::NativeRemoteSetupState::Absent|super::super::job_transport::NativeRemoteSetupState::Settled){return Ok(false);}
    if let Some(binding)=owner.chat_ingress(){for slot in &plan.slots{if let Ok(chat)=owner.registry.lock().map_err(error)?.chat(&slot.chat_id){if binding.coordinator.snapshot(&chat)?.is_some_and(|s|s.preparing||s.thread.is_some_and(|t|matches!(t.thread_state,crate::native_chat_dispatch::ThreadState::Starting|crate::native_chat_dispatch::ThreadState::Running))){return Ok(false);}}}}
    if cancelled_start["service_live"]==true&&cancelled_start["service_owner"]["operation_id"]==intent.operation_id{
        // Only this job's exact model generation is stopped; a reused engine
        // owned by an older/different job remains warm and available.
        let stopped=host.model_call(intent,&json!({"action":"stop","pool_id":plan.pool_id,"expected_owner":cancelled_start["service_owner"]}))?;
        publish(root,"model-stop-observation.json",&stopped,false)?;if stopped["stopped"]!=true{return Ok(false);}
    }
    if let Some(tunnel)=host.runtime(&intent.job_id)?.lock().map_err(error)?.tunnel.take(){tunnel.stop().map_err(rpc_error)?;}
    if intent.source.local_transport.is_some() {
        if let Some(actor)=owner.agent_activation_service(){actor.release_qualification_fence(&plan.slots.iter().map(|s|s.id.clone()).collect::<Vec<_>>(),plan.address)?;actor.release_pending_qualification_job(&intent.job_id)?;}
    }
    Ok(true)
}

/// No model/transport/artifact/fence calls: old settled jobs must not touch a
/// successor that now owns the same pool/address. Reservation removal is exact.
pub(super) fn finalize_cancelled(host:&NativeOwnerConnectorJobHost,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<()> {
    let owner=retained_job_scope(host,intent,pin,root)?;
    let progress:Value=serde_json::from_slice(&read_private(root,"progress.json")?.ok_or_else(||error("Cancellation progress is absent"))?)?;
    if progress["cancel_requested"]!=true||progress["cancellation_settled"]!=true {return Err(error("Qualification cancellation has not settled; reservation preserved"));}
    let Some(plan)=read_plan(root)? else{return Ok(());};
    if plan.intent_sha256!=pin.sha256 {return Err(error("Cancelled qualification plan changed"));}
    let mut reservations=vec![];
    for slot in &plan.slots {
        if let Some(variant)=&slot.variant {
            let agent=variant.agent()?;
            let Some(NativeLaunchSelection::Qualification{permit})=&agent.launch_authority else{return Err(error("Cancelled slot has no exact qualification permit"));};
            reservations.push(json!({"agent_id":slot.id,"chat_id":slot.chat_id,"config_hash":slot.config_hash,"permit":permit}));
        }
    }
    let receipt=json!({"version":1,"job_id":intent.job_id,"operation_id":intent.operation_id,"intent_sha256":pin.sha256,"reservations":reservations});
    if let Some(bytes)=read_private(root,"qualification-reservations-finalized.json")? {
        if serde_json::from_slice::<Value>(&bytes)?!=receipt {return Err(error("Cancelled reservation finalization identity changed"));}
        return Ok(());
    }
    if let Some(binding)=owner.chat_ingress() {
        for slot in &plan.slots {
            if let Ok(chat)=owner.registry.lock().map_err(error)?.chat(&slot.chat_id) {
                if binding.coordinator.snapshot(&chat)?.is_some_and(|s|s.preparing||s.thread.is_some_and(|t|matches!(t.thread_state,crate::native_chat_dispatch::ThreadState::Starting|crate::native_chat_dispatch::ThreadState::Running))) {
                    return Err(error("Cancelled qualification worker is not joined; reservation preserved"));
                }
            }
        }
    }
    // Load only the immutable source metadata. Runtime/code/model generations
    // may legitimately have changed since cancellation; never revalidate or
    // relaunch the old engine to release these exact retained reservations.
    let source:crate::native_chat_startup::NativeChatStartupManifest=serde_json::from_slice(&pinned(&intent.source.startup_source)?)?;
    if source.execution_host_id!=owner.host_id||source.platform_config.state.directory.canonicalize()?!=owner.platform_root {return Err(error("Cancelled qualification source belongs to another owner"));}
    let original=source.agents.iter().find(|a|a.agent_id==intent.source.source_agent_id).ok_or_else(||error("Cancelled qualification source agent is absent"))?;
    for slot in &plan.slots {
        let Some(variant)=&slot.variant else{continue;};let agent=variant.agent()?;
        let Some(NativeLaunchSelection::Qualification{permit})=&agent.launch_authority else{return Err(error("Cancelled slot permit is absent"));};
        let scope=crate::native_launch_authority::qualification::NativeCancelledQualificationScope {
            execution_host_id:&owner.host_id,connector_registry_root:&intent.connector_registry_root,agent_registry_root:&intent.agent_registry_root,
            connection_id:intent.connection["id"].as_str().ok_or_else(||error("Cancelled connection identity absent"))?,
            job_id:&intent.job_id,operation_id:&intent.operation_id,agent_id:&slot.id,chat_id:&slot.chat_id,config_hash:slot.config_hash,
        };
        crate::native_launch_authority::qualification::NativeQualificationAuthority::finalize_cancelled(permit,&scope,&owner.platform_root,&original.resources,agent)?;
    }
    publish(root,"qualification-reservations-finalized.json",&receipt,true)?;Ok(())
}

#[cfg(test)]
mod slot_recovery_tests {
    use super::*;
    #[test]
    fn initial_setup_slot_defaults_worker_and_never_replaces_explicit_owner_roles() {
        let slot:Slot=serde_json::from_value(json!({"id":"D1","config_hash":Sha256Digest::hash(b"exact configuration"),"context":86016,"gpu":"0","proposed":true,"chat_id":"fixture-chat","request_id":"explicit-setup"})).unwrap();
        let record=new_setup_slot_record(&slot,&json!("local"),"retained-model");
        let temp=tempfile::tempdir().unwrap();
        let created=crate::agents::create_slot_if_absent(temp.path(),record.clone()).unwrap();
        assert_eq!(created["agent"]["role"],"worker");
        assert_eq!(created["enabled"],false);
        for role in ["worker","manager","unassigned"] {
            let temp=tempfile::tempdir().unwrap();
            let mut owned=record.clone();owned["role"]=json!(role);
            crate::agents::create_slot_if_absent(temp.path(),owned).unwrap();
            assert!(crate::agents::create_slot_if_absent(temp.path(),record.clone()).is_err());
            let retained=crate::agents::inspect_readonly(temp.path()).unwrap().unwrap();
            assert_eq!(retained["agents"][0]["role"],role);
            assert_eq!(retained["agents"][0]["enabled"],false);
        }
    }
    #[test]
    fn proposed_slot_creation_is_once_only_and_completed_proof_never_recreates_owner_deletion() {
        let mut slot:Slot=serde_json::from_value(json!({"id":"D1","config_hash":Sha256Digest::hash(b"exact configuration"),"context":86016,"gpu":"0","proposed":true,"chat_id":"fixture-chat","request_id":"explicit-setup"})).unwrap();
        assert!(may_create_slot(&slot,false));
        slot.creation_started=true;
        let retained=serde_json::to_vec(&slot).unwrap();let recovered:Slot=serde_json::from_slice(&retained).unwrap();
        assert!(!may_create_slot(&recovered,false),"Owner deletion after observed/started creation is never recreated");
        slot.creation_started=false;
        assert!(!may_create_slot(&slot,true),"Even an older plan without the new fact cannot recreate after full proof/work");
        slot.proposed=false;assert!(!may_create_slot(&slot,false));
    }
    #[test]
    fn only_unused_owner_setup_can_replace_an_older_failed_model() {
        let mut plan:Plan=serde_json::from_value(json!({"version":1,"intent_sha256":Sha256Digest::hash(b"owner setup"),"artifact_operation":"fixture","pool_id":"pool","configuration":{},"address":"127.0.0.1:19096","nonce":"fixture","slots":[{"id":"D3","config_hash":Sha256Digest::hash(b"slot"),"context":65536,"gpu":"0","proposed":false,"chat_id":"fixture","request_id":"fixture"}]})).unwrap();
        assert!(unused_setup_model(&NativeQualificationPurpose::Setup,&plan));
        assert!(!unused_setup_model(&NativeQualificationPurpose::Capacity,&plan));
        // A borrowed running generation does not set start_requested, but its
        // retained runtime/process phase still prevents a replacement dispatch.
        plan.runtime_source=Some(NativeSupportingEvidence{path:PathBuf::from("borrowed-runtime"),sha256:Sha256Digest::hash(b"borrowed")});
        assert!(!plan.start_requested);assert!(!unused_setup_model(&NativeQualificationPurpose::Setup,&plan));
        plan.runtime_source=None;plan.slots[0].submitted=true;
        assert!(!unused_setup_model(&NativeQualificationPurpose::Setup,&plan));
        plan.slots[0].submitted=false;plan.slots[0].creation_started=true;
        assert!(unused_setup_model(&NativeQualificationPurpose::Setup,&plan),"Saved slot row bookkeeping is not a model effect");
    }
    #[test]
    fn retained_generation_failure_precedes_absence_and_cannot_become_a_restart() {
        let observed=json!({"service_live":false,"healthy":false,"spawn_unresolved":false,"failure":{"error":"could not bind inference UNIX socket: path too long"}});
        let result:io::Result<()>=reject_model_failure(&observed,"exact-pool","current-operation",true).and_then(|_|panic!("Failed generation cannot reach absence/start handling"));
        let message=result.unwrap_err().to_string();assert!(message.contains("Exact model generation failed in pool exact-pool"));assert!(message.contains("path too long"));
        assert!(!message.contains("retained model-start observation is absent"));
        let mut old=observed.clone();old["service_owner"]=json!({"operation_id":"older-owner-setup"});
        assert!(reject_model_failure(&old,"pool","new-owner-setup",false).is_ok());
        assert!(reject_model_failure(&old,"pool","new-owner-setup",true).is_err());
        assert!(reject_model_failure(&old,"pool","older-owner-setup",false).is_err());
        old["spawn_unresolved"]=json!(true);assert!(reject_model_failure(&old,"pool","new-owner-setup",false).is_err());
        old["spawn_unresolved"]=json!(false);old["service_live"]=json!(true);assert!(reject_model_failure(&old,"pool","new-owner-setup",false).is_err());
        reject_model_failure(&json!({"service_live":false}),"never-started","new-operation",false).unwrap();
        let long=json!({"failure":{"error":"x".repeat(5000)}});assert!(reject_model_failure(&long,"pool","current-operation",true).unwrap_err().to_string().len()<1500);
    }
}
