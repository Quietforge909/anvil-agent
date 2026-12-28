//! Concrete desktop-owned connector qualification. Model-host scripts supply
//! installation/process observations only; the ordinary native foreground
//! owns the trial, tools, memory, receipts and independent verification.
use super::{jobs::{NativeConnectorSetupSource,NativeConnectorJobIntent,NativeConnectorSelectedSlot,NativeConnectorQualificationObservation,NativeConnectorJobHost},job_transport::{NativeRemoteSetupAction,NativeRemoteSetupObservation},windows::NativeSshTunnel};
use super::super::OwnerApi;
use crate::{native_chat_startup::{NativeChatStartupManifest,NativeChatStartupAgent,verified_native_chat_manifest},native_inference_recipe::NativeInferenceRecipe,native_runtime_profile::NativeSupportingEvidence,native_launch_authority::qualification::NativeQualificationPurpose};
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::{Root,file_state},private_fs};
use serde::{Serialize,Deserialize};
use serde_json::{Value,json};
use std::{collections::BTreeMap,io::{self,Read},path::{Path,PathBuf},sync::{Arc,Mutex,Weak}};

#[path="connector_qualification.rs"]
mod qualifier;
#[path="connector_local_choices.rs"]
mod local_choices;
pub(in crate::service) struct NativeOwnerConnectorJobHost {
    owner:Weak<OwnerApi>,sources:Vec<NativeConnectorSetupSource>,
    metadata:BTreeMap<Sha256Digest,SourceMetadata>,
    runtimes:Mutex<BTreeMap<String,Arc<Mutex<qualifier::Runtime>>>>,
}
#[derive(Clone)]
struct SourceMetadata { profile:String, runtime:Value, ceiling:u32 }

/// Immutable lookup metadata is not launch authority. A selected setup still
/// re-verifies its source, executable bundle, recipe and current tool revision.
fn source_metadata(source:&NativeConnectorSetupSource)->io::Result<SourceMetadata>{
    let startup:NativeChatStartupManifest=serde_json::from_slice(&pinned(&source.startup_source)?)?;
    let agent=startup.agents.iter().find(|a|a.agent_id==source.source_agent_id).ok_or_else(||error("Selected source agent is absent"))?;
    let registration:Value=serde_json::from_slice(&pinned(&source.model_registration)?)?;
    if registration["profile"]["id"]!=agent.model.profile_id{return Err(error("Source model registration and selected profile differ"));}
    let recipe:NativeInferenceRecipe=serde_json::from_slice(&pinned(&agent.inference_recipe)?)?;
    let raw:Value=serde_json::from_slice(&pinned(&recipe.runtime_source)?)?;
    let runtime=if raw["schema"]=="local-ai.native-qualified-runtime.v1"{raw["identity"].clone()}else if let Some(local)=&source.local_transport{super::local_transport::normalize_runtime(&raw,local)?}else{raw};
    let ceiling=registration["profile"]["context_ceiling"].as_u64().and_then(|n|u32::try_from(n).ok()).ok_or_else(||error("Source context ceiling is absent"))?;
    Ok(SourceMetadata{profile:agent.model.profile_id.clone(),runtime,ceiling})
}
fn error(value:impl std::fmt::Display)->io::Error{io::Error::other(value.to_string())}
fn digest(value:&impl Serialize)->io::Result<Sha256Digest>{Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))}
fn requested_setup_profile<'a>(connection:&'a Value,profiles:&'a [String])->io::Result<Option<&'a str>> {
    // A connector identifies the physical host. Its saved profile is only the
    // default for connection setup; explicit per-slot allocations select the
    // model for a shared-engine qualification group.
    if let Some(selected)=profiles.first() {
        if selected.is_empty()||profiles.iter().any(|profile|profile!=selected) {
            return Err(error("Select one model profile for this shared-engine slot group"));
        }
        return Ok(Some(selected.as_str()));
    }
    Ok(connection["configuration"]["profile"].as_str())
}
fn pinned(pin:&NativeSupportingEvidence)->io::Result<Vec<u8>>{
    if !pin.path.is_absolute(){return Err(error("Connector source requires an absolute artifact"));}
    let root=Root::open(pin.path.parent().ok_or_else(||error("Source parent absent"))?)?;let name=pin.path.file_name().and_then(|n|n.to_str()).ok_or_else(||error("Source filename invalid"))?;
    let(mut file,before)=root.open_read(name).map_err(error)?;if before.links!=1||before.size<1||before.size>16*1024*1024{return Err(error("Connector source custody/bound changed"));}
    let mut bytes=vec![];Read::by_ref(&mut file).take(16*1024*1024+1).read_to_end(&mut bytes)?;
    if file_state(&file)?!=before||Sha256Digest::hash(&bytes)!=pin.sha256{return Err(error("Connector source identity changed"));}Ok(bytes)
}
fn directory(path:&Path)->io::Result<PathBuf>{if !path.exists(){private_fs::create_directory(path)?;}let root=Root::open(path)?;if !private_fs::is_owner_private(root.path())?{return Err(error("Connector trial requires private desktop custody"));}Ok(root.path().into())}
fn publish(root:&Path,name:&str,value:&impl Serialize,new:bool)->io::Result<NativeSupportingEvidence>{
    let root=Root::open(root)?;let bytes=serde_json::to_vec(value)?;
    if new{crate::private_state::atomic_new(&root,name,&bytes)?;}else{crate::private_state::atomic_pointer(&root,name,&bytes)?;}
    Ok(NativeSupportingEvidence{path:root.path().join(name),sha256:Sha256Digest::hash(&bytes)})
}
pub(super) struct Seed {startup:NativeChatStartupManifest,agent:NativeChatStartupAgent,recipe:NativeInferenceRecipe,registration:Value,runtime_source:Value}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupCatalog {version:u16,execution_host_id:String,startup_sha256:Sha256Digest,sources:Vec<SetupSource>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupSource {startup_source:NativeSupportingEvidence,source_agent_id:String,source_commit:String,#[serde(default)]bundle:Option<super::job_transport::NativeSetupBundle>,model_registration:NativeSupportingEvidence,#[serde(default)]component_transport:Option<super::activation::NativeServiceAdapter>,#[serde(default)]local_transport:Option<super::local_transport::NativeLocalModelTransport>}
impl OwnerApi {
    pub(in crate::service) fn connector_catalog_root(&self)->PathBuf{self.platform_root.join("native-connector-catalog")}
    pub(in crate::service) fn connector_source_problems(&self)->Value{
        let path=self.connector_catalog_root().join("unavailable-current.json");
        match std::fs::read(&path){
            Ok(bytes)if bytes.len()<=1024*1024=>serde_json::from_slice::<Value>(&bytes).ok().filter(Value::is_array).unwrap_or_else(||json!([{"source":"Saved connector setup","error":"Saved setup diagnostics are malformed"}])),
            Err(error)if error.kind()==io::ErrorKind::NotFound=>json!([]),
            _=>json!([{"source":"Saved connector setup","error":"Saved setup diagnostics could not be read"}]),
        }
    }
    pub(in crate::service) fn record_connector_source_problem(&self,source:&str,detail:&str){
        let result=(||->io::Result<()>{
            let root=directory(&self.connector_catalog_root())?;
            let value=json!({"source":source,"error":detail,"inference_started":false});
            let name=format!("unavailable-{}.json",digest(&value)?);
            if !root.join(&name).try_exists()?{publish(&root,&name,&value,true)?;}
            let current=root.join("unavailable-current.json");
            let mut rows:Vec<Value>=if current.is_file(){serde_json::from_slice(&std::fs::read(&current)?)?}else{vec![]};
            if !rows.contains(&value)&&rows.len()<64{rows.push(value);publish(&root,"unavailable-current.json",&rows,false)?;}
            Ok(())
        })();
        if let Err(error)=result{eprintln!("Connector source diagnostic could not be retained: {error}");}
    }
    pub(in crate::service) fn prepare_connector_jobs_from_pin(self:&Arc<Self>,pin:&NativeSupportingEvidence)->io::Result<Arc<super::jobs::NativeConnectorJobService>>{
        if !private_fs::is_owner_private(&pin.path)?{return Err(error("Trusted native setup catalogs require private desktop custody"));}
        let diagnostics=directory(&self.connector_catalog_root())?;
        publish(&diagnostics,"unavailable-current.json",&Vec::<Value>::new(),false)?;
        let catalog:SetupCatalog=serde_json::from_slice(&pinned(pin)?)?;
        let roster=self.runtime_roster().ok_or_else(||error("Attach complete native startup before setup sources"))?;
        if catalog.version!=1||catalog.execution_host_id!=self.host_id||roster.startup_source.as_ref().is_none_or(|source|source.sha256!=catalog.startup_sha256){return Err(error("Native setup catalog belongs to another exact desktop startup"));}
        let mut sources=vec![];
        for input in catalog.sources{
            let name=input.model_registration.path.display().to_string();
            let result=(||->io::Result<NativeConnectorSetupSource>{
                let mut source=if let Some(local)=input.local_transport {if input.bundle.is_some(){return Err(error("Local sources do not accept SSH installation bundles"));}NativeConnectorSetupSource::new_local(input.startup_source,input.source_agent_id,input.source_commit,input.model_registration,local)?}else{NativeConnectorSetupSource::new(input.startup_source,input.source_agent_id,input.source_commit,input.bundle.ok_or_else(||error("SSH source requires its retained installation bundle"))?,input.model_registration)?};
                if let Some(adapter)=input.component_transport{source=source.with_component_transport(adapter)?;}
                Ok(source)
            })();
            match result{Ok(source)=>sources.push(source),Err(error)=>self.record_connector_source_problem(&name,&error.to_string())}
        }
        self.prepare_connector_jobs(sources)
    }
}
impl NativeOwnerConnectorJobHost {
    fn component_call(&self,source:&NativeConnectorSetupSource,kind:&str,request:&Value)->io::Result<Option<Value>>{
        let Some(adapter)=&source.component_transport else{return Ok(None)};
        let seed=self.seed(source)?;if seed.startup.scope!=crate::native_chat_startup::NativeStartupScope::ComponentOnly{return Err(error("Component connector adapters are isolated qualification fixtures only"));}
        source.verify()?;
        let spec=local_ai_isolation::BoundedCommandSpec{program:adapter.executable.path.clone(),arguments:adapter.arguments.iter().map(std::ffi::OsString::from).collect(),environment:adapter.environment.iter().map(|(k,v)|(k.into(),v.into())).collect(),current_directory:adapter.working_directory.clone(),timeout:std::time::Duration::from_millis(adapter.operation_timeout_ms),terminate_grace:std::time::Duration::from_secs(2),readiness_timeout:std::time::Duration::from_secs(1),readiness_prefix:None,max_stdout_bytes:4*1024*1024,max_stderr_bytes:16*1024};
        let mut child=local_ai_isolation::BoundedChild::spawn(&spec).map_err(error)?;
        let birth=child.process_birth().map_err(error)?;
        child.release(&serde_json::to_vec(&json!({"version":1,"kind":kind,"request":request,"source":source}))?).map_err(error)?;
        let result=child.wait(&mut||false).map_err(error)?;
        if !result.passed()||result.stdout.truncated{
            let owner=self.owner()?;let root=directory(&owner.platform_root.join("native-connector-rpc-failures"))?;
            let pin=publish(&root,&format!("failure-{}.json",uuid::Uuid::new_v4()),&json!({"scope":"ComponentOnly bounded transport diagnostic; no model qualification","kind":kind,"operation_id":request["operation_id"],"adapter_sha256":digest(adapter)?,"process_birth":birth,"receipt":result}),true)?;
            return Err(error(format!("The bounded component model transport failed; exact diagnostic: {}",pin.path.display())));
        }
        Ok(Some(serde_json::from_slice(&result.stdout.retained_bytes())?))
    }
    fn model_call(&self,intent:&NativeConnectorJobIntent,request:&Value)->io::Result<Value>{
        if let Some(local)=&intent.source.local_transport {
            local.verify_connection(&intent.connection)?;
            if request["action"]=="start" {self.owner()?.retain_wsl_session(&local.distro)?;}
            let mut observed=local.call("model",request)?;
            if observed["service_live"]==true&&observed["healthy"]==true {
                let sample=self.owner()?.hardware_sample().map_err(|(_,v)|error(v))?;
                observed["gpu"]=super::local_transport::selected_windows_gpu(&sample,&local.windows_gpu_id)?;
            }
            return Ok(observed);
        }
        if let Some(value)=self.component_call(&intent.source,"model",request)?{return Ok(value);}
        intent.source.ssh_bundle()?.model_call(&intent.connector_registry_root,intent.connection["id"].as_str().ok_or_else(||error("Connection ID absent"))?,&intent.connection["configuration"],request).map_err(|(_,v)|error(v))
    }
    fn artifacts_call(&self,intent:&NativeConnectorJobIntent,operation:&str,start:bool,cancel:bool)->io::Result<NativeRemoteSetupObservation>{
        if let Some(local)=&intent.source.local_transport {
            local.verify_connection(&intent.connection)?;
            let value=local.call("artifacts",&json!({"operation_id":operation,"action":if cancel{"cancel"}else if start{"verify_artifacts"}else{"status"},"profile_sha256":intent.source.model_registration.sha256}))?;
            return super::job_transport::decode_observation(operation,&serde_json::to_vec(&value)?,true,local.adapter.sha256,local.adapter.sha256,intent.source.model_registration.sha256).map_err(|(_,v)|error(v));
        }
        if let Some(value)=self.component_call(&intent.source,"artifacts",&json!({"operation_id":operation,"action":if cancel{"cancel"}else if start{"verify_artifacts"}else{"status"}}))?{
            return intent.source.ssh_bundle()?.decode_observation(operation,&serde_json::to_vec(&value)?,true).map_err(|(_,v)|error(v));
        }
        intent.source.ssh_bundle()?.artifacts_call(&intent.connector_registry_root,intent.connection["id"].as_str().ok_or_else(||error("Connection ID absent"))?,&intent.connection["configuration"],operation,start,cancel).map_err(|(_,v)|error(v))
    }
    pub(in crate::service) fn new(owner:&Arc<OwnerApi>,sources:Vec<NativeConnectorSetupSource>)->io::Result<Arc<Self>>{
        if sources.len()>64{return Err(error("Select at most 64 trusted native connector setup sources"));}
        let mut metadata=BTreeMap::new();
        for source in &sources{
            match source_metadata(source){Ok(value)=>{metadata.insert(source.source_identity_sha256,value);},Err(error)=>owner.record_connector_source_problem(&source.model_registration.path.display().to_string(),&error.to_string())}
        }
        Ok(Arc::new(Self{owner:Arc::downgrade(owner),sources,metadata,runtimes:Mutex::new(BTreeMap::new())}))
    }
    fn owner(&self)->io::Result<Arc<OwnerApi>>{self.owner.upgrade().ok_or_else(||error("Desktop owner has closed"))}
    fn seed(&self,source:&NativeConnectorSetupSource)->io::Result<Seed>{
        source.verify().map_err(|e|error(format!("Connector source verification: {e}")))?;let owner=self.owner()?;
        let startup=verified_native_chat_manifest(&source.startup_source,&owner.platform_root,&owner.host_id).map_err(|e|error(format!("Connector source startup {}: {e}",source.startup_source.path.display())))?;
        let agent=startup.agents.iter().find(|a|a.agent_id==source.source_agent_id).cloned().ok_or_else(||error("Native source agent absent"))?;
        let recipe:NativeInferenceRecipe=serde_json::from_slice(&pinned(&agent.inference_recipe)?)?;
        let evidence=local_ai_store::EvidenceStore::open(owner.platform_root.join("native-startup-evidence")).map_err(error)?;
        #[cfg(windows)]
        let effective=crate::native_desktop_tools::resolve(&owner.platform_root,&owner.host_id,&agent.runtime_manifest,&evidence).map_err(|e|error(format!("Connector source tool manifest {}: {e}",agent.runtime_manifest.path.display())))?;
        #[cfg(windows)]
        let runtime=&effective.runtime;
        #[cfg(not(windows))]
        let runtime=crate::native_runtime_profile::NativeRuntimeManifest::load(&agent.runtime_manifest.path,&evidence).map_err(error)?;
        #[cfg(not(windows))]
        if runtime.evidence_sha256!=agent.runtime_manifest.sha256{return Err(error("Complete native runtime source changed"));}
        crate::native_inference_recipe::NativeInferenceRecipe::load(&agent.inference_recipe,&evidence).map_err(|e|error(format!("Connector source inference recipe {}: {e}",agent.inference_recipe.path.display())))?.verify_runtime_manifest(&runtime).map_err(error)?;
        let registration:Value=serde_json::from_slice(&pinned(&source.model_registration)?)?;
        let runtime_source:Value=serde_json::from_slice(&pinned(&recipe.runtime_source)?)?;
        let runtime_source=if runtime_source["schema"]=="local-ai.native-qualified-runtime.v1"{runtime_source["identity"].clone()}else if let Some(local)=&source.local_transport {super::local_transport::normalize_runtime(&runtime_source,local)?}else{runtime_source};
        let identity=&recipe.profile.identity;let model=&registration["model"];
        if recipe.version!=1||!matches!(recipe.profile.wire_protocol,local_ai_model::LlamaCppWireProtocol::LlamaCpp|local_ai_model::LlamaCppWireProtocol::LlamaCppOpenAiV1)
            ||recipe.adapter.protocol!=local_ai_model::LlamaCppTurnProtocol::LlamaCppOpenAiV1
            ||agent.model.manifest_sha256!=Some(recipe.selected_profile.manifest_sha256)
            ||agent.model.context_tokens!=recipe.profile.context_size
            ||model["model_id"]!=identity.model||model["model_revision"]!=identity.model_revision
            ||model["model_sha256"]!=json!(identity.artifact_sha256)||model["model_quantization"]!=identity.quantization
            ||model["runtime_revision"]!=identity.runtime_revision||model["alias"]!=recipe.profile.model_alias
            ||model["fingerprint"]!=recipe.profile.expected_system_fingerprint
            ||registration["profile"]["id"]!=agent.model.profile_id
            ||startup.scope==crate::native_chat_startup::NativeStartupScope::Production&&(!matches!(identity.inference_mode,local_ai_core::InferenceMode::Resident)||if source.local_transport.is_some(){!matches!(identity.locality,local_ai_core::Locality::SameMachine)||!matches!(identity.egress_policy,local_ai_core::EgressPolicy::Offline)}else{!matches!(identity.locality,local_ai_core::Locality::Remote)||!matches!(identity.egress_policy,local_ai_core::EgressPolicy::OwnerAuthorizedSession)}) {
            return Err(error("Installer registration and complete native selected profile describe different model/runtime artifacts"));
        }
        Ok(Seed{startup,agent,recipe,registration,runtime_source})
    }
    fn runtime(&self,id:&str)->io::Result<Arc<Mutex<qualifier::Runtime>>>{
        let mut runtimes=self.runtimes.lock().map_err(error)?;Ok(runtimes.entry(id.into()).or_insert_with(||Arc::new(Mutex::new(qualifier::Runtime::default()))).clone())
    }
}
impl NativeConnectorJobHost for NativeOwnerConnectorJobHost {
    fn report_source_problem(&self,source:&str,detail:&str){if let Ok(owner)=self.owner(){owner.record_connector_source_problem(source,detail);}}
    fn slot_profile_bounds(&self,connection:&Value,profile:&str,gpu:&str)->io::Result<Option<Value>> {
        let mut bounds=None;
        for source in &self.sources {
            if (connection["kind"]=="local")!=source.local_transport.is_some(){continue;}
            if let Some(local)=&source.local_transport {if local.verify_connection(connection).is_err(){continue;}}
            let Some(metadata)=self.metadata.get(&source.source_identity_sha256).filter(|m|m.profile==profile)else{continue;};
            let Some(ordinal)=metadata.runtime["configuration"]["gpu"].as_u64()else{continue;};
            if gpu!=ordinal.to_string()&&!source.local_transport.as_ref().is_some_and(|local|gpu==local.device_identity){continue;}
            if bounds.is_some(){return Err(error("Choose one profile/device metadata source"));}
            bounds=Some(json!({"minimum_context":32768,"context_ceiling":metadata.ceiling.min(262144),
                "default_context":metadata.runtime["configuration"]["context"],"context_editable":true,
                "context_limit_source":"Current platform/profile limit; not a measured memory fit"}));
        }
        Ok(bounds)
    }
    fn validate_slot_draft(&self,connection:&Value,profile:&str,gpu:&str,context:u32)->io::Result<Option<String>> {
        let mut matching=Vec::new();
        for source in &self.sources {
            if (connection["kind"]=="local")!=source.local_transport.is_some(){continue;}
            if let Some(local)=&source.local_transport {if local.verify_connection(connection).is_err(){continue;}}
            let Some(metadata)=self.metadata.get(&source.source_identity_sha256).filter(|m|m.profile==profile)else{continue};
            let ordinal=metadata.runtime["configuration"]["gpu"].as_u64().and_then(|n|u32::try_from(n).ok()).ok_or_else(||error("Trusted profile device ordinal absent"))?;
            if gpu!=ordinal.to_string()&&!source.local_transport.as_ref().is_some_and(|local|gpu==local.device_identity) {continue;}
            super::qualification_model::allocation(&metadata.runtime,&[context],Some(ordinal),metadata.ceiling)?;
            matching.push(ordinal.to_string());
        }
        if matching.len()>1 {return Err(error("Choose one exact trusted profile/device source for this draft"));}
        Ok(matching.pop())
    }
    fn restore_qualification_fence(&self,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<()> {qualifier::restore_pending_fence(self,intent,pin,root)}
    fn local_model_choices(&self)->io::Result<Vec<Value>> {local_choices::snapshot(self)}
    fn setup_model_choices(&self)->io::Result<Vec<Value>> {
        let mut profiles=BTreeMap::new();
        for source in &self.sources {
            if source.local_transport.is_some(){continue;}
            if let Some(metadata)=self.metadata.get(&source.source_identity_sha256) {
                profiles.entry(metadata.profile.clone()).or_insert_with(||json!({"id":metadata.profile,"name":metadata.profile,"kind":"ssh","context_ceiling":metadata.ceiling,"source":"trusted_setup_catalog","inference_started":false}));
            }
        }
        Ok(profiles.into_values().collect())
    }

    fn capacity_reserved_ids(&self)->io::Result<Vec<String>> {let owner=self.owner()?;let mut ids=owner.registry.lock().map_err(error)?.chats(true).map_err(error)?.into_iter().map(|chat|chat.agent_id).collect::<std::collections::BTreeSet<_>>();if let Some(roster)=owner.runtime_roster(){ids.extend(roster.agents.keys().cloned());}Ok(ids.into_iter().collect())}
    fn restore_admissions(&self)->io::Result<()> {self.restore_local_admissions()}
    fn admit_capacity_choice(&self,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,proof:&NativeSupportingEvidence)->io::Result<()> {qualifier::admit_capacity_choice(self,intent,pin,proof)}
    fn source(&self,connection:&Value,_purpose:&NativeQualificationPurpose,slots:&[NativeConnectorSelectedSlot])->io::Result<NativeConnectorSetupSource>{
        if !matches!(connection["kind"].as_str(),Some("ssh"|"local")){return Err(error("Select a native model-host connector"));}
        let owner=self.owner()?;let profiles=if slots.is_empty(){vec![]}else{
            let (root,_)=owner.native_control_roots().map_err(|(_,v)|error(v))?;
            let state=crate::agents::inspect_readonly(&root).map_err(error)?.ok_or_else(||error("Selected slot registry is absent"))?;
            let mut profiles=vec![];
            for slot in slots{let a=state["agents"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==slot.id)).ok_or_else(||error("Selected saved slot is absent"))?;
                if a["config_hash"]!=json!(slot.config_hash)||a["connection_id"]!=connection["id"]{return Err(error("Selected slot configuration/connection changed"));}
                profiles.push(a["profile"].as_str().ok_or_else(||error("Selected slot profile absent"))?.to_owned());}
            profiles
        };
        let requested=requested_setup_profile(connection,&profiles)?;let mut matching=vec![];
        for source in &self.sources{
            if (connection["kind"]=="local")!=source.local_transport.is_some(){continue;}
            let Some(metadata)=self.metadata.get(&source.source_identity_sha256)else{continue};
            if requested.is_some_and(|profile|profile!=metadata.profile)||profiles.iter().any(|p|p!=&metadata.profile){continue;}
            if let Some(local)=&source.local_transport{if local.verify_connection(connection).is_err(){continue;}}
            matching.push(source.clone());
        }
        if matching.len()!=1{return Err(error("Choose one complete accepted native profile for these slots; no model or allocation was inferred"));}Ok(matching.remove(0))
    }
    fn remote(&self,source:&NativeConnectorSetupSource,connection:&Value,operation:&str,action:NativeRemoteSetupAction)->io::Result<NativeRemoteSetupObservation>{
        self.seed(source)?;let owner=self.owner()?;
        if let Some(local)=&source.local_transport {
            local.verify_connection(connection)?;
            let value=local.call("setup",&json!({"operation_id":operation,"action":match action{NativeRemoteSetupAction::Install=>"install",NativeRemoteSetupAction::Status=>"status",NativeRemoteSetupAction::Cancel=>"cancel"},"installer_sha256":local.adapter.sha256}))?;
            return super::job_transport::decode_observation(operation,&serde_json::to_vec(&value)?,false,local.adapter.sha256,local.adapter.sha256,source.model_registration.sha256).map_err(|(_,v)|error(v));
        }
        if let Some(value)=self.component_call(source,"setup",&json!({"operation_id":operation,"action":match action{NativeRemoteSetupAction::Install=>"install",NativeRemoteSetupAction::Status=>"status",NativeRemoteSetupAction::Cancel=>"cancel"}}))?{
            return source.ssh_bundle()?.decode_observation(operation,&serde_json::to_vec(&value)?,false).map_err(|(_,v)|error(v));
        }
        let root=qualifier::connector_root(&owner,connection)?;
        source.ssh_bundle()?.call(&root,connection["id"].as_str().ok_or_else(||error("Connection ID absent"))?,&connection["configuration"],operation,action).map_err(|(_,v)|error(v["error"].as_str().unwrap_or("Pod setup observation failed")))
    }
    fn activate_prepared_slot(&self,intent:&NativeConnectorJobIntent)->io::Result<()> {
        if let Some(target)=&intent.enable_after_setup {
            self.owner()?.agent_activation_service().ok_or_else(||error("Local model lifecycle is unavailable"))?.enqueue(&target.id,target.config_hash)?;
        }
        Ok(())
    }
    fn qualify(&self,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<NativeConnectorQualificationObservation>{
        qualifier::advance(self,intent,pin,root)
    }
    fn release_pre_dispatch_fence(&self,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<()> {
        let owner=self.owner()?;
        if pinned(pin)?!=serde_json::to_vec(intent)?||pin.path!=root.join("intent.json")||owner.host_id!=intent.parent_host_id||root!=owner.platform_root.join("native-connector-jobs").join(&intent.job_id) {return Err(error("Pre-dispatch cancellation intent custody changed"));}
        if intent.source.local_transport.is_some() {
            owner.agent_activation_service().ok_or_else(||error("Local model lifecycle is unavailable"))?.release_pending_qualification_job(&intent.job_id)?;
        }
        Ok(())
    }
    fn cancel_qualification(&self,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<bool>{qualifier::cancel(self,intent,pin,root)}
    fn finalize_cancelled_qualification(&self,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<()>{qualifier::finalize_cancelled(self,intent,pin,root)}
    fn interrupt_qualification(&self,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path)->io::Result<()>{qualifier::interrupt(self,intent,pin,root)}
    fn verify_qualification(&self,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,proof:&NativeSupportingEvidence)->io::Result<()>{qualifier::verify(self,intent,pin,proof)}
}

#[cfg(test)]
mod selected_slot_profile_tests {
    use super::*;
    #[test]
    fn cached_draft_metadata_does_not_open_unselected_broken_runtime_sources(){
        // These deliberately non-launchable records represent already-indexed
        // metadata only. Any selected setup must still call source.verify().
        let temp=tempfile::tempdir().unwrap();
        let source=|name:&str|{let pin=NativeSupportingEvidence{path:temp.path().join(name),sha256:Sha256Digest::hash(name.as_bytes())};NativeConnectorSetupSource{version:1,startup_source:pin.clone(),source_agent_id:"D1".into(),source_commit:"0".repeat(40),bundle:None,model_registration:pin,component_transport:None,local_transport:None,source_identity_sha256:Sha256Digest::hash(name.as_bytes())}};
        let healthy=source("healthy");let bad=source("bad");
        let metadata=BTreeMap::from([
            (healthy.source_identity_sha256,SourceMetadata{profile:"healthy-model".into(),runtime:json!({"configuration":{"gpu":0,"checkpoints":17,"vision_placement":"cpu"}}),ceiling:131072}),
            (bad.source_identity_sha256,SourceMetadata{profile:"broken-model".into(),runtime:json!({}),ceiling:131072}),
        ]);
        let host=NativeOwnerConnectorJobHost{owner:Weak::new(),sources:vec![bad,healthy],metadata,runtimes:Mutex::new(BTreeMap::new())};
        assert_eq!(host.validate_slot_draft(&json!({"kind":"ssh"}),"healthy-model","0",65536).unwrap(),Some("0".into()));
        let bounds=host.slot_profile_bounds(&json!({"kind":"ssh"}),"healthy-model","0").unwrap().unwrap();
        assert_eq!(bounds["context_editable"],true);
        assert_eq!(bounds["minimum_context"],32768);
        assert_eq!(bounds["context_ceiling"],131072);
        assert!(host.slot_profile_bounds(&json!({"kind":"ssh"}),"healthy-model","1").unwrap().is_none());
        assert_eq!(host.validate_slot_draft(&json!({"kind":"ssh"}),"healthy-model","0",131072).unwrap(),Some("0".into()));
        assert!(host.validate_slot_draft(&json!({"kind":"ssh"}),"healthy-model","0",132096).is_err());
        assert!(host.validate_slot_draft(&json!({"kind":"ssh"}),"broken-model","0",65536).is_err());
        assert!(host.sources[1].verify().is_err(),"Indexing a draft never fabricates launch authority");
    }
    #[test]
    fn explicit_slot_profile_wins_over_connection_default() {
        let connection=json!({"configuration":{"profile":"previous-model"}});
        let slots=vec!["new-model".to_owned();3];
        assert_eq!(requested_setup_profile(&connection,&slots).unwrap(),Some("new-model"));
        assert_eq!(connection["configuration"]["profile"],"previous-model");
    }
    #[test]
    fn connection_setup_without_selected_slots_keeps_saved_default() {
        let connection=json!({"configuration":{"profile":"previous-model"}});
        assert_eq!(requested_setup_profile(&connection,&[]).unwrap(),Some("previous-model"));
        assert_eq!(requested_setup_profile(&json!({"configuration":{}}),&[]).unwrap(),None);
    }
    #[test]
    fn mixed_slot_profiles_cannot_borrow_a_matching_connection_default() {
        let connection=json!({"configuration":{"profile":"one"}});
        assert!(requested_setup_profile(&connection,&["one".into(),"two".into()]).is_err());
    }
}
