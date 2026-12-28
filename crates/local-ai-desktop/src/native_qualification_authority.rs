//! Explicit owner-job authority for a saved full-platform trial. A trial is
//! neither an enabled agent nor a measured model admission. Its immutable
//! permit binds the job, credential reference, full recipe and observed process.
use crate::{agents,connectors,native_inference_recipe::NativeInferenceRecipe,
    native_runtime_profile::NativeSupportingEvidence,
    owner_ui_registry::{ChatRecord,ChatTarget,ModelProfileReference},
    service::{NativeServiceProcessReceipt,NativeServiceReadinessReceipt}};
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::{Root,file_state},private_fs};
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use std::{io::{self,Read},path::{Path,PathBuf}};
#[path="native_qualification_resources.rs"]
pub(crate) mod resources;

#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum NativeQualificationPurpose {Setup,Validate,Capacity}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeQualificationPermit {
    pub version:u16,
    pub purpose:NativeQualificationPurpose,
    pub execution_host_id:String,
    pub connector_registry_root:PathBuf,
    pub agent_registry_root:PathBuf,
    pub connection_id:String,
    pub connection_sha256:Sha256Digest,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub key_reference_sha256:Option<Sha256Digest>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub local_transport_identity:Option<Sha256Digest>,
    pub job_id:String,
    pub operation_id:String,
    pub agent_id:String,
    pub config_hash:Sha256Digest,
    pub model:ModelProfileReference,
    pub runtime_manifest:NativeSupportingEvidence,
    pub inference_recipe:NativeSupportingEvidence,
    pub behavior_profile_sha256:Sha256Digest,
    pub chat_id:String,
    pub target:ChatTarget,
    pub process:NativeServiceProcessReceipt,
    pub readiness:NativeServiceReadinessReceipt,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub resource_snapshot:Option<NativeSupportingEvidence>,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeQualificationReceipt {
    pub version:u16,
    pub agent_id:String,
    pub execution_host_id:String,
    pub chat_id:String,
    pub connection_id:String,
    pub job_id:String,
    pub operation_id:String,
    pub permit_sha256:Sha256Digest,
    pub config_hash:Sha256Digest,
    pub inference_recipe_sha256:Sha256Digest,
    pub process_sha256:Sha256Digest,
    pub qualification_only:bool,
}
#[derive(Clone)]
pub struct NativeQualificationAuthority {pin:NativeSupportingEvidence,permit:NativeQualificationPermit}
/// Exact retained owner-job identity. This is cancellation metadata authority,
/// never permission to launch, reacquire a lease or inspect a live generation.
#[derive(Clone)]
pub(crate) struct NativeCancelledQualificationScope<'a> {
    pub execution_host_id:&'a str,
    pub connector_registry_root:&'a Path,
    pub agent_registry_root:&'a Path,
    pub connection_id:&'a str,
    pub job_id:&'a str,
    pub operation_id:&'a str,
    pub agent_id:&'a str,
    pub chat_id:&'a str,
    pub config_hash:Sha256Digest,
}
pub struct NativeQualificationLease {authority:NativeQualificationAuthority,receipt:NativeQualificationReceipt}
fn error(value:impl std::fmt::Display)->io::Error{io::Error::other(value.to_string())}
fn digest(value:&impl Serialize)->io::Result<Sha256Digest>{Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))}
fn read(pin:&NativeSupportingEvidence,private:bool)->io::Result<Vec<u8>> {
    if !pin.path.is_absolute(){return Err(error("Qualification artifact requires an absolute path"));}
    let root=Root::open(pin.path.parent().ok_or_else(||error("Missing qualification parent"))?)?;
    let name=pin.path.file_name().and_then(|n|n.to_str()).ok_or_else(||error("Invalid qualification artifact"))?;
    let(mut file,before)=root.open_read(name).map_err(error)?;
    if before.links!=1||before.size<0||before.size>16*1024*1024||private&&!private_fs::is_owner_private(&pin.path)? {return Err(error("Qualification artifact custody changed"));}
    let mut bytes=vec![];Read::by_ref(&mut file).take(16*1024*1024+1).read_to_end(&mut bytes)?;
    if file_state(&file)?!=before||Sha256Digest::hash(&bytes)!=pin.sha256{return Err(error("Qualification artifact identity changed"));}
    Ok(bytes)
}
fn registry(root:&Path,request:Value)->io::Result<Value>{connectors::execute(root,&serde_json::to_vec(&request)?).map_err(error)}
impl NativeQualificationPermit {
    fn verify(&self)->io::Result<()> {
        if !matches!(self.version,1|2) || self.execution_host_id.is_empty()
            || !uuid::Uuid::parse_str(&self.chat_id).is_ok_and(|id|id.get_version_num()==4&&id.to_string()==self.chat_id)
            || !uuid::Uuid::parse_str(&self.operation_id).is_ok_and(|id|id.to_string()==self.operation_id)
            || self.process.version!=1||self.process.process_id==0||self.process.start_identity.is_empty()
            // A matching shared service may predate this qualification job.
            // Preserve its genuine launch operation rather than relabeling it
            // as job-owned; readiness/runtime pins bind that exact generation.
            || !uuid::Uuid::parse_str(&self.process.operation_id).is_ok_and(|id|id.to_string()==self.process.operation_id)
            ||self.readiness.version!=1
            || self.readiness.process_sha256!=digest(&self.process)?
            || self.readiness.descriptor_sha256!=self.process.descriptor_sha256 {
            return Err(error("Qualification job/process identity is incomplete or changed"));
        }
        let state=registry(&self.connector_registry_root,json!({"action":"list"}))?;
        let connection=state["connections"].as_array().or_else(||state["connectors"].as_array())
            .and_then(|rows|rows.iter().find(|r|r["id"]==self.connection_id)).ok_or_else(||error("Qualification connection is absent"))?;
        if connectors::configuration_identity(connection).map_err(error)?!=self.connection_sha256{return Err(error("Qualification connection configuration changed"));}
        if connection["kind"]=="ssh" {
            if self.version!=1||self.local_transport_identity.is_some(){return Err(error("SSH qualification identity changed"));}
            let key_id=connection["configuration"]["key_id"].as_str().ok_or_else(||error("Qualification requires the selected SSH key reference"))?;
            let key=state["keys"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==key_id)).ok_or_else(||error("Qualification key reference is absent"))?;
            if Some(digest(key)?)!=self.key_reference_sha256{return Err(error("Qualification key reference changed"));}
        }else if connection["kind"]!="local"||self.version!=2||self.key_reference_sha256.is_some()||self.local_transport_identity.is_none(){return Err(error("Local qualification requires its genuine typed transport and no SSH credential"));}
        let job=registry(&self.connector_registry_root,json!({"action":"job_get","id":self.job_id}))?;
        if job["connection_id"]!=self.connection_id||job["phase"]!="verifying"
            || job["detail"]["operation_id"]!=self.operation_id
            || job["detail"]["qualification_purpose"]!=serde_json::to_value(&self.purpose)? {
            return Err(error("Qualification is not authorized by this active explicit owner job"));
        }
        if connection["kind"]=="local" {
            let pin:NativeSupportingEvidence=serde_json::from_value(job["detail"]["intent"].clone())?;
            let intent:Value=serde_json::from_slice(&read(&pin,true)?)?;
            let transport=&intent["source"]["local_transport"];
            if intent["version"]!=2 || intent["source"]["version"]!=2 || !transport.is_object()
                || self.local_transport_identity!=Some(digest(&("local-ai.native-local-model-transport.v1",transport))?)
                || transport["distro"]!=connection["configuration"]["distro"]||transport["device_identity"]!=connection["configuration"]["device_identity"]
                || transport["device_ordinal"]!=connection["configuration"]["gpu"] {
                return Err(error("Local qualification transport changed from its explicit owner intent"));
            }
        }
        let view=agents::inspect_readonly(&self.agent_registry_root).map_err(error)?.ok_or_else(||error("Qualification agent registry is absent"))?;
        let slot=view["agents"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==self.agent_id)).ok_or_else(||error("Qualification slot is absent"))?;
        if slot["config_hash"]!=json!(self.config_hash)||slot["connection_id"]!=self.connection_id
            ||slot["profile"]!=self.model.profile_id||slot["context_tokens"]!=self.model.context_tokens {
            return Err(error("Qualification slot configuration changed"));
        }
        let recipe:NativeInferenceRecipe=serde_json::from_slice(&read(&self.inference_recipe,true)?)?;
        let _:Value=serde_json::from_slice(&read(&self.runtime_manifest,false)?)?;
        if recipe.version!=1||recipe.selected_profile.id!=self.model.profile_id
            ||Some(recipe.selected_profile.manifest_sha256)!=self.model.manifest_sha256
            ||recipe.profile.context_size!=self.model.context_tokens||recipe.behavior_profile.manifest_sha256!=self.behavior_profile_sha256
            ||recipe.connector_address!=self.readiness.address||recipe.profile.model_alias!=self.readiness.model_alias
            ||recipe.attachment.inference_host_process_id!=Some(self.process.process_id)
            ||recipe.attachment.readiness_evidence_sha256!=digest(&self.readiness)?
            ||digest(&recipe.profile.identity)?!=self.process.engine_identity_sha256 {
            return Err(error("Qualification recipe differs from its full profile and actual process/readiness proof"));
        }
        let ready:NativeServiceReadinessReceipt=serde_json::from_slice(&read(&recipe.readiness_source,true)?)?;
        if digest(&ready)?!=digest(&self.readiness)?{return Err(error("Qualification readiness source changed"));}
        let runtime_source:Value=serde_json::from_slice(&read(&recipe.runtime_source,true)?)?;
        if runtime_source["process"]!=serde_json::to_value(&self.process)? {return Err(error("Qualification runtime source does not retain this exact process generation"));}
        Ok(())
    }
    /// Only the trusted owner job actor calls this after observing the real
    /// process and readiness. The permit is retained before any trial lease.
    pub(crate) fn retain(&self,root:&Path)->io::Result<NativeSupportingEvidence> {
        self.verify()?;
        if !root.exists(){private_fs::create_directory(root)?;}
        let directory=Root::open(root)?;
        if !private_fs::is_owner_private(directory.path())?{return Err(error("Qualification permits require private custody"));}
        let bytes=serde_json::to_vec(self)?;let sha=Sha256Digest::hash(&bytes);let name=format!("permit-{sha}.json");
        let pin=NativeSupportingEvidence{path:directory.path().join(&name),sha256:sha};
        if pin.path.try_exists()? {read(&pin,true)?;}else{
            #[cfg(windows)] crate::private_state::atomic_new(&directory,&name,&bytes)?;
            #[cfg(not(windows))] {
                use std::io::Write;
                let stage=format!(".qualification-{}",uuid::Uuid::new_v4());
                let mut file=directory.create_private_child(&stage,false).map_err(error)?;
                file.write_all(&bytes)?;file.sync_all()?;drop(file);
                directory.rename_child_no_replace(&stage,&name).map_err(error)?;
                private_fs::sync_directory(directory.path())?;
            }
        }
        Ok(pin)
    }
}
impl NativeQualificationAuthority {
    /// The caller has proved cancellation settled from its private retained job
    /// progress and joined workers. Unlike acquisition this works after the job
    /// becomes Cancelled, without touching any model/artifact/fence endpoint.
    pub(crate) fn finalize_cancelled(
        pin:&NativeSupportingEvidence,scope:&NativeCancelledQualificationScope<'_>,
        platform:&Path,source:&crate::native_chat_startup::NativeStartupResources,
        expected:&crate::native_chat_startup::NativeChatStartupAgent,
    )->io::Result<()> {
        let permit:NativeQualificationPermit=serde_json::from_slice(&read(pin,true)?)?;
        if permit.execution_host_id!=scope.execution_host_id||permit.connector_registry_root!=scope.connector_registry_root
            ||permit.agent_registry_root!=scope.agent_registry_root||permit.connection_id!=scope.connection_id
            ||permit.job_id!=scope.job_id||permit.operation_id!=scope.operation_id||permit.agent_id!=scope.agent_id
            ||permit.chat_id!=scope.chat_id||permit.config_hash!=scope.config_hash||expected.agent_id!=scope.agent_id
            ||permit.model!=expected.model||permit.runtime_manifest.path!=expected.runtime_manifest.path
            ||permit.runtime_manifest.sha256!=expected.runtime_manifest.sha256||permit.inference_recipe.path!=expected.inference_recipe.path
            ||permit.inference_recipe.sha256!=expected.inference_recipe.sha256||permit.behavior_profile_sha256!=expected.behavior_profile.manifest_sha256 {
            return Err(error("Cancelled qualification permit differs from its exact retained job/slot"));
        }
        let job=registry(scope.connector_registry_root,json!({"action":"job_get","id":scope.job_id}))?;
        if job["connection_id"]!=scope.connection_id||job["detail"]["operation_id"]!=scope.operation_id
            ||job["detail"]["qualification_purpose"]!=serde_json::to_value(&permit.purpose)?
            ||!matches!(job["phase"].as_str(),Some("verifying"|"failed"|"cancelled")) {
            return Err(error("Cancelled qualification job metadata differs; reservation preserved"));
        }
        let snapshot=permit.resource_snapshot.as_ref().ok_or_else(||error("Cancelled qualification resource snapshot is absent"))?;
        let resources=resources::NativeQualificationResourceSnapshot::load(snapshot)?.verify(platform,&permit,source)?;
        if serde_json::to_value(resources)?!=serde_json::to_value(&expected.resources)? {
            return Err(error("Cancelled qualification resources differ from their exact snapshot"));
        }
        agents::QualificationReservation {agent_id:permit.agent_id,chat_id:permit.chat_id,
            config_hash:permit.config_hash,permit_sha256:pin.sha256}.finalize_cancelled(scope.agent_registry_root).map_err(error)
    }
    pub(crate) fn snapshot_resources(&self,platform:&Path,source:&crate::native_chat_startup::NativeStartupResources)->io::Result<crate::native_chat_startup::NativeStartupResources>{
        let pin=self.permit.resource_snapshot.as_ref().ok_or_else(||error("A full-platform qualification requires its frozen copied-resource receipt"))?;
        resources::NativeQualificationResourceSnapshot::load(pin)?.verify(platform,&self.permit,source)
    }
    pub(crate) fn binds_chat(&self,chat:&ChatRecord)->io::Result<()>{self.check_chat(chat,false)}
    pub(crate) fn verify_artifacts(&self,runtime:&NativeSupportingEvidence,recipe:&NativeSupportingEvidence,behavior:Sha256Digest)->io::Result<()> {
        if runtime.path!=self.permit.runtime_manifest.path||runtime.sha256!=self.permit.runtime_manifest.sha256
            ||recipe.path!=self.permit.inference_recipe.path||recipe.sha256!=self.permit.inference_recipe.sha256||behavior!=self.permit.behavior_profile_sha256 {
            return Err(error("Qualification cannot launch a different full runtime, recipe or behavior profile"));
        }
        self.permit.verify()
    }
    pub(crate) fn select(pin:NativeSupportingEvidence,host:&str,agent:&str,connection:&str,model:&ModelProfileReference)->io::Result<Self>{
        let permit:NativeQualificationPermit=serde_json::from_slice(&read(&pin,true)?)?;
        if permit.execution_host_id!=host||permit.agent_id!=agent||permit.connection_id!=connection||&permit.model!=model{return Err(error("Qualification authority belongs to another selection"));}
        permit.verify()?;Ok(Self{pin,permit})
    }
    pub(crate) fn receipt(&self)->io::Result<NativeQualificationReceipt>{
        self.permit.verify()?;
        Ok(NativeQualificationReceipt{version:1,agent_id:self.permit.agent_id.clone(),execution_host_id:self.permit.execution_host_id.clone(),chat_id:self.permit.chat_id.clone(),connection_id:self.permit.connection_id.clone(),job_id:self.permit.job_id.clone(),operation_id:self.permit.operation_id.clone(),permit_sha256:self.pin.sha256,config_hash:self.permit.config_hash,inference_recipe_sha256:self.permit.inference_recipe.sha256,process_sha256:digest(&self.permit.process)?,qualification_only:true})
    }
    fn check_chat(&self,chat:&ChatRecord,stop:bool)->io::Result<()> {
        if stop||chat.id!=self.permit.chat_id||chat.host_id!=self.permit.execution_host_id
            ||chat.agent_id!=self.permit.agent_id||chat.target!=self.permit.target||chat.model.as_ref()!=Some(&self.permit.model){return Err(error("Qualification chat scope changed or owner requested Stop"));}
        self.receipt()?;Ok(())
    }
    pub(crate) fn inspect_for_chat(&self,chat:&ChatRecord,stop:bool)->io::Result<NativeQualificationReceipt>{self.check_chat(chat,stop)?;self.receipt()}
    fn reservation(&self)->agents::QualificationReservation{agents::QualificationReservation{agent_id:self.permit.agent_id.clone(),chat_id:self.permit.chat_id.clone(),config_hash:self.permit.config_hash,permit_sha256:self.pin.sha256}}
    pub(crate) fn acquire(&self,chat:&ChatRecord,stop:bool)->io::Result<NativeQualificationLease>{
        self.check_chat(chat,stop)?;let receipt=self.receipt()?;
        agents::qualification_acquire(&self.permit.agent_registry_root,&self.reservation()).map_err(error)?;
        Ok(NativeQualificationLease{authority:self.clone(),receipt})
    }
}
impl NativeQualificationLease {
    pub(crate) fn receipt(&self)->&NativeQualificationReceipt{&self.receipt}
    pub(crate) fn recheck(&self,chat:&ChatRecord,stop:bool)->io::Result<()>{self.authority.check_chat(chat,stop)?;agents::qualification_check(&self.authority.permit.agent_registry_root,&self.authority.reservation()).map_err(error)}
    pub(crate) fn release(self)->io::Result<()>{agents::qualification_release(&self.authority.permit.agent_registry_root,&self.authority.reservation()).map_err(error)}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_ui_registry::{NewChat,OwnerUiRegistry,SelectTarget};
    fn pin(path:&Path,value:&impl Serialize)->NativeSupportingEvidence{
        use std::io::Write;let bytes=serde_json::to_vec(value).unwrap();let mut file=private_fs::create_file(path,false).unwrap();file.write_all(&bytes).unwrap();file.sync_all().unwrap();
        NativeSupportingEvidence{path:path.into(),sha256:Sha256Digest::hash(&bytes)}
    }
    fn call(root:&Path,value:Value)->Value {registry(root,value).unwrap()}
    #[test]
    fn retained_job_permit_cannot_enable_slot_or_escape_exact_trial_chat_and_recipe() {
        // Typed synthetic process evidence only: no process, model, network or
        // full-runtime qualification is claimed by this authority regression.
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();private_fs::restrict(&root).unwrap();
        let croot=root.join("connectors");let aroot=root.join("agents");let app=root.join("app");let metadata=root.join("metadata");let project=root.join("project");
        for path in [&app,&metadata,&project]{private_fs::create_directory(path).unwrap();}
        call(&croot,json!({"action":"key_save","id":"key","name":"Synthetic reference","public_key":"ssh-ed25519 synthetic","fingerprint":"SHA256:synthetic","credential_id":"private-reference-only"}));
        call(&croot,json!({"action":"save","connector":{"id":"pod","name":"Synthetic pod","kind":"ssh","role":"worker","configuration":{"user":"root","host":"fixture.invalid","port":2199,"key_id":"key"}}}));
        let mut recipe=crate::native_inference_recipe::synthetic_fixture_recipe(&root);
        let model=ModelProfileReference{profile_id:recipe.selected_profile.id.clone(),context_tokens:recipe.profile.context_size,manifest_sha256:Some(recipe.selected_profile.manifest_sha256)};
        let mut registry=OwnerUiRegistry::open(&metadata,&app,"H1").unwrap();
        let chat=registry.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Qualification authority component".into(),host_id:"H1".into(),agent_id:"Q1".into(),target:SelectTarget::General(project),conversation_id:None,model:Some(model.clone()),created_ms:1}).unwrap();
        agents::execute(&aroot,&serde_json::to_vec(&json!({"action":"save","agent":{"id":"Q1","connection_id":"pod","gpu":"0","profile":model.profile_id,"context_tokens":model.context_tokens,"role":"worker","temporary":false}})).unwrap()).unwrap();
        let slot=agents::inspect_readonly(&aroot).unwrap().unwrap()["agents"][0].clone();
        let operation=uuid::Uuid::new_v4().to_string();let descriptor=Sha256Digest::hash(b"synthetic-descriptor");
        let process=NativeServiceProcessReceipt{version:1,operation_id:uuid::Uuid::new_v4().to_string(),service_id:"fixture".into(),descriptor_sha256:descriptor,engine_identity_sha256:digest(&recipe.profile.identity).unwrap(),process_id:123,start_identity:"synthetic-not-a-real-process".into()};
        let ready=NativeServiceReadinessReceipt{version:1,descriptor_sha256:descriptor,process_sha256:digest(&process).unwrap(),address:recipe.connector_address,model_alias:recipe.profile.model_alias.clone(),health:json!({"status":"ok"}),models:json!({"data":[]}),observed_ms:1};
        recipe.readiness_source=pin(&root.join("job-readiness.json"),&ready);recipe.attachment.readiness_evidence_sha256=recipe.readiness_source.sha256;
        recipe.runtime_source=pin(&root.join("job-runtime.json"),&json!({"process":process}));recipe.attachment.runtime_evidence_sha256=recipe.runtime_source.sha256;recipe.attachment.inference_host_process_id=Some(process.process_id);
        let recipe_pin=pin(&root.join("job-recipe.json"),&recipe);let runtime=pin(&root.join("full-runtime-component-only.json"),&json!({"component_only":true}));
        let job=call(&croot,json!({"action":"job_create","connection_id":"pod"}));let job_id=job["id"].as_str().unwrap().to_owned();
        for phase in ["connecting","inspecting","preparing","installing","starting","verifying"]{call(&croot,json!({"action":"job_advance","id":job_id,"phase":phase,"detail":{"operation_id":operation,"qualification_purpose":"validate"}}));}
        let state=call(&croot,json!({"action":"list"}));
        let permit=NativeQualificationPermit{version:1,purpose:NativeQualificationPurpose::Validate,execution_host_id:"H1".into(),connector_registry_root:croot.clone(),agent_registry_root:aroot.clone(),connection_id:"pod".into(),connection_sha256:connectors::configuration_identity(&state["connections"][0]).unwrap(),key_reference_sha256:Some(digest(&state["keys"][0]).unwrap()),local_transport_identity:None,job_id:job_id.clone(),operation_id:operation,agent_id:"Q1".into(),config_hash:serde_json::from_value(slot["config_hash"].clone()).unwrap(),model:model.clone(),runtime_manifest:runtime.clone(),inference_recipe:recipe_pin.clone(),behavior_profile_sha256:recipe.behavior_profile.manifest_sha256,chat_id:chat.id.clone(),target:chat.target.clone(),process,readiness:ready,resource_snapshot:None};
        assert_ne!(permit.process.operation_id,permit.operation_id); // borrowed generation keeps original ownership
        let mut invalid_process=permit.clone();invalid_process.process.operation_id="not-an-operation".into();assert!(invalid_process.retain(&root.join("invalid-permits")).is_err());
        // Isolated cancellation metadata fixture, not a full/model admission.
        use crate::native_chat_startup::*;
        let source=NativeStartupResources {memory:NativeStartupMemory::Disabled,skills:NativeStartupSkills::Disabled,vector:None,
            catalog_ranking:NativeStartupRanking::Disabled,source_discovery:NativeStartupSources::Disabled,communication:NativeStartupCommunication::Disabled,
            session_policy:crate::native_session_policy::NativeSessionPolicy::accepted(),thinking_preference:None,
            thinking_shares:local_ai_core::tool_interface::ThinkingShares {medium:20,high:30,max:50},desktop:NativeStartupDesktop::PendingProvider};
        let job_root=app.join("native-connector-jobs").join(&job_id);for path in [app.join("native-connector-jobs"),job_root.clone(),job_root.join("resources")] {private_fs::create_directory(&path).unwrap();}
        let snapshot=resources::NativeQualificationResourceSnapshot {version:1,execution_host_id:"H1".into(),job_id:job_id.clone(),chat_id:chat.id.clone(),root:job_root.join("resources").canonicalize().unwrap(),source_resources_sha256:digest(&source).unwrap(),resources:source.clone(),copied_trees:Default::default()};
        let mut permit=permit;permit.resource_snapshot=Some(pin(&job_root.join("snapshot.json"),&snapshot));
        let pin=permit.retain(&root.join("permits")).unwrap();let authority=NativeQualificationAuthority::select(pin.clone(),"H1","Q1","pod",&model).unwrap();
        authority.verify_artifacts(&runtime,&recipe_pin,recipe.behavior_profile.manifest_sha256).unwrap();
        let lease=authority.acquire(&chat,false).unwrap();assert!(lease.receipt().qualification_only);lease.recheck(&chat,false).unwrap();
        call(&croot,json!({"action":"role","id":"pod","role":"manager"}));
        lease.recheck(&chat,false).unwrap(); // cosmetic role is not allocation authority
        let mut other=chat.clone();other.id=uuid::Uuid::new_v4().to_string();assert!(authority.acquire(&other,false).is_err());assert!(authority.inspect_for_chat(&chat,true).is_err());
        let view=agents::inspect_readonly(&aroot).unwrap().unwrap();assert_eq!(view["agents"][0]["enabled"],false);assert_eq!(view["agents"][0]["verified"],false);
        call(&croot,json!({"action":"job_advance","id":job_id,"phase":"cancelled","detail":{"reason":"owner cancelled","operation_id":permit.operation_id,"qualification_purpose":"validate"}}));
        assert!(lease.recheck(&chat,false).is_err());drop(lease); // stopped NeedsReconciliation retains reservation
        agents::qualification_check(&aroot,&authority.reservation()).unwrap();
        let expected=NativeChatStartupAgent {agent_id:"Q1".into(),connection_id:Some("pod".into()),launch_authority:None,
            logical_profile_id:local_ai_core::ProfileId::new(),model:model.clone(),selected_profile:recipe.selected_profile.clone(),behavior_profile:recipe.behavior_profile.clone(),
            runtime_manifest:runtime.clone(),inference_recipe:recipe_pin.clone(),approved_capabilities:vec![],remaining_attempts:1,idle_poll_interval_ms:100,resources:source.clone(),
            vault:crate::native_worker_vault::NativeVaultSelection::OwnerPrivateFile {platform_identity_sha256:Sha256Digest::hash(b"component only"),path:root.join("unused-key")}};
        let scope=NativeCancelledQualificationScope {execution_host_id:"H1",connector_registry_root:&croot,agent_registry_root:&aroot,connection_id:"pod",job_id:&job_id,operation_id:&permit.operation_id,agent_id:"Q1",chat_id:&chat.id,config_hash:permit.config_hash};
        let before=agents::inspect_readonly(&aroot).unwrap().unwrap();
        let mut wrong=scope.clone();wrong.operation_id="foreign operation";
        assert!(NativeQualificationAuthority::finalize_cancelled(&pin,&wrong,&app,&source,&expected).is_err());
        let mut bad_snapshot=snapshot.clone();bad_snapshot.chat_id=uuid::Uuid::new_v4().to_string();
        let mut bad_permit=permit.clone();bad_permit.resource_snapshot=Some(self::pin(&job_root.join("foreign-snapshot.json"),&bad_snapshot));
        let bad_pin=self::pin(&job_root.join("foreign-permit.json"),&bad_permit);
        assert!(NativeQualificationAuthority::finalize_cancelled(&bad_pin,&scope,&app,&source,&expected).is_err());
        assert_eq!(agents::inspect_readonly(&aroot).unwrap().unwrap(),before);
        NativeQualificationAuthority::finalize_cancelled(&pin,&scope,&app,&source,&expected).unwrap();
        NativeQualificationAuthority::finalize_cancelled(&pin,&scope,&app,&source,&expected).unwrap();
        assert!(authority.acquire(&chat,false).is_err());
        assert!(agents::inspect_readonly(&aroot).unwrap().unwrap()["agents"][0]["chat_id"].is_null());
    }
}
