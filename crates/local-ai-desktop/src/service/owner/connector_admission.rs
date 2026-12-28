//! Reuse the full foreground proof, then publish one idle local lifecycle admission.
use super::*;
use crate::native_model_admission::{self as journal,Admission,Phase};
use super::super::super::activation::{NativeAgentServiceDescriptor,NativeAgentServiceMember,NativeServiceReadiness};

pub(super) fn immutable(root:&Path,name:&str,value:&impl Serialize)->io::Result<NativeSupportingEvidence> {
    let bytes=serde_json::to_vec(value)?;
    let pin=NativeSupportingEvidence{path:root.join(name),sha256:Sha256Digest::hash(&bytes)};
    if pin.path.try_exists()? {pinned(&pin)?;return Ok(pin);}
    publish(root,name,value,true)
}
pub(super) fn retire_qualified(root:&Path,pool:&str,process:&NativeServiceProcessReceipt,mut call:impl FnMut(&Value)->io::Result<Value>)->io::Result<Option<NativeSupportingEvidence>> {
    // Journal lineage hashes the canonical JSON value, not struct field order.
    let process_sha=digest(&serde_json::to_value(process)?)?;
    if let Some(bytes)=read_private(root,"local-admission-retirement.json")? {
        let value:Value=serde_json::from_slice(&bytes)?;
        if value["process_sha256"]!=json!(process_sha)||value["operation_id"]!=process.operation_id||value["observation"]["stopped"]!=true||value["observation"]["service_live"]!=false||value["observation"]["spawn_unresolved"]!=false {return Err(error("Retained retirement belongs to another or unresolved generation"));}
        return Ok(Some(NativeSupportingEvidence{path:root.join("local-admission-retirement.json"),sha256:Sha256Digest::hash(&bytes)}));
    }
    let observed=call(&json!({"action":"status","pool_id":pool}))?;
    let owned=&observed["service_owner"];
    if owned["operation_id"]!=process.operation_id||owned["pid"].as_u64()!=Some(u64::from(process.process_id))
        ||format!("{}:{}",owned["boot_id"].as_str().unwrap_or(""),owned["start_ticks"].as_str().unwrap_or(""))!=process.start_identity {return Err(error("Original qualification process birth cannot be independently reconciled for retirement"));}
    immutable(root,"local-admission-retirement-intent.json",&json!({"version":1,"process_sha256":process_sha,"pool_id":pool,"expected_owner":owned}))?;
    let stopped=call(&json!({"action":"stop","pool_id":pool,"expected_owner":owned}))?;
    if stopped["stopped"]!=true||stopped["service_live"]!=false||stopped["spawn_unresolved"]!=false {return Ok(None);}
    immutable(root,"local-admission-retirement.json",&json!({"version":1,"operation_id":process.operation_id,"process_sha256":process_sha,"observation":stopped})).map(Some)
}
fn apply(owner:&OwnerApi,record:&Admission)->io::Result<()> {
    record.verify(&owner.host_id)?;
    let proof:Proof=serde_json::from_slice(&journal::pinned(&record.proof)?)?;
    let intent:NativeConnectorJobIntent=serde_json::from_slice(&journal::pinned(&record.intent)?)?;
    let binding=owner.chat_ingress().ok_or_else(||error("Native foreground unavailable during admission"))?;
    let activation=owner.agent_activation_service().ok_or_else(||error("Attach the single native activation actor before admission"))?;
    let mut variants=vec![];
    let state=crate::agents::inspect_readonly(&intent.agent_registry_root).map_err(error)?.ok_or_else(||error("Qualified slot registry unavailable"))?;
    for pin in &record.variants {
        let variant:NativeModelVariant=serde_json::from_slice(&journal::pinned(pin)?)?;
        let agent=variant.agent()?;
        let Some(NativeLaunchSelection::Registered{agent_id,expected_config_hash,..})=&agent.launch_authority else{return Err(error("Admitted variant lacks exact registered configuration"));};
        if !state["agents"].as_array().is_some_and(|rows|rows.iter().any(|r|r["id"]==*agent_id&&r["config_hash"]==json!(expected_config_hash))) {
            return Err(error("Owner changed or removed a qualified slot; admission cannot overwrite it"));
        }
        variants.push(variant);
    }
    let mut applying=record.clone();
    if applying.phase!=Phase::Committed {applying.phase=Phase::Applying;journal::save(&owner.platform_root,&applying)?;}
    let prior=journal::records(&owner.platform_root,&owner.host_id)?.into_iter().filter(|r|record.supersedes.contains(&r.proof.sha256)).map(|r|r.descriptor).collect::<Vec<_>>();
    // Stage the same actor before publication. A failed staging/retirement
    // leaves an Applying journal and hidden variants, automatically retried.
    activation.stage_descriptor(&record.descriptor,&prior)?;
    // A committed reboot restore only reconnects immutable metadata. It must
    // not restamp capacity evidence or replace a later owner preference.
    if record.phase!=Phase::Committed {
        let fingerprints=variants.iter().map(|v| {
            let recipe:crate::native_inference_recipe::NativeInferenceRecipe=serde_json::from_slice(&journal::pinned(&v.agent()?.inference_recipe)?)?;
            Ok(recipe.profile.expected_system_fingerprint)
        }).collect::<io::Result<Vec<_>>>()?;
        crate::agents::execute(&intent.agent_registry_root,&serde_json::to_vec(&json!({"action":"verify","ids":proof.trials.iter().map(|s|&s.agent_id).collect::<Vec<_>>(),"evidence":record.proof.path,"min_free_mib":proof.minimum_free_mib,"successful_turns":proof.trials.len(),"source_commit":proof.source_commit,"runtime_fingerprints":fingerprints}))?).map_err(error)?;
    }
    if record.phase!=Phase::Committed {
        for variant in &variants {binding.coordinator.admit_qualification_variant(variant,&record.proof)?;}
    }
    applying.phase=Phase::Committed;journal::save(&owner.platform_root,&applying)?;
    Ok(())
}

pub(super) fn admit(host:&NativeOwnerConnectorJobHost,owner:&OwnerApi,intent:&NativeConnectorJobIntent,pin:&NativeSupportingEvidence,root:&Path,seed:&Seed,plan:&Plan,proof:&Proof,proof_pin:&NativeSupportingEvidence)->io::Result<Option<NativeConnectorQualificationObservation>> {
    if seed.startup.scope!=NativeStartupScope::Production||proof.version!=2 {return Err(error("Local lifecycle admission requires real Production full-platform qualification"));}
    if let Some(retained)=journal::records(&owner.platform_root,&owner.host_id)?.into_iter().find(|r|r.proof.sha256==proof_pin.sha256) {
        apply(owner,&retained)?;
        if let Some(actor)=owner.agent_activation_service(){actor.release_qualification_fence(&plan.slots.iter().map(|s|s.id.clone()).collect::<Vec<_>>(),plan.address)?;actor.release_pending_qualification_job(&intent.job_id)?;}
        return Ok(None);
    }
    let local=intent.source.local_transport.as_ref().ok_or_else(||error("Local model transport absent"))?;
    let process=plan.process.as_ref().ok_or_else(||error("Qualified process receipt absent"))?;
    if process.operation_id!=intent.operation_id {return Err(error("Local admission cannot transfer an unrelated warm engine; use an exact job-owned generation"));}
    // Only the already-settled trial's exact owned generation is retired. The
    // next explicit Send will launch a fresh lifecycle operation, not a task.
    let Some(retirement)=retire_qualified(root,&plan.pool_id,process,|request|host.model_call(intent,request))? else{return Ok(Some(pending("Confirming exact qualification model/relay retirement before metadata admission")))};
    let members=proof.admitted_variants.iter().map(|variant| {
        let agent=variant.agent()?;let slot=plan.slots.iter().find(|s|s.id==agent.agent_id).ok_or_else(||error("Qualified member not in retained plan"))?;
        Ok(NativeAgentServiceMember{agent_id:agent.agent_id.clone(),connection_id:intent.connection["id"].as_str().ok_or_else(||error("Qualified connector absent"))?.into(),gpu:slot.gpu.clone(),config_hash:slot.config_hash,model:agent.model.clone(),runtime_manifest_sha256:agent.runtime_manifest.sha256,inference_recipe_sha256:agent.inference_recipe.sha256,behavior_profile_sha256:agent.behavior_profile.manifest_sha256})
    }).collect::<io::Result<Vec<_>>>()?;
    let engine=digest(&seed.recipe.profile.identity)?;
    let adapter=local.lifecycle_adapter(&json!({"version":1,"configuration":plan.configuration,"registration_sha256":intent.source.model_registration.sha256,"engine_identity_sha256":engine,"members":members}))?;
    let service_id=format!("local-{}",&proof_pin.sha256.to_string()[..24]);
    let descriptor=NativeAgentServiceDescriptor{version:1,service_id:service_id.clone(),execution_host_id:owner.host_id.clone(),members,engine_identity_sha256:engine,adapter,readiness:NativeServiceReadiness{address:plan.address,model_alias:seed.recipe.profile.model_alias.clone(),bearer_token_file:None},retained_process:None,retained_process_source:None};
    let descriptor=immutable(root,&format!("{service_id}-descriptor.json"),&descriptor)?;
    let variants=proof.admitted_variants.iter().map(|variant|immutable(root,&format!("admitted-{}.json",variant.identity()?),variant)).collect::<io::Result<Vec<_>>>()?;
    let ids=proof.admitted_variants.iter().map(|v|v.source_agent_id.clone()).collect::<std::collections::BTreeSet<_>>();
    let mut supersedes=vec![];
    for old in journal::records(&owner.platform_root,&owner.host_id)? {
        let descriptor:NativeAgentServiceDescriptor=serde_json::from_slice(&journal::pinned(&old.descriptor)?)?;
        if descriptor.readiness.address==plan.address||old.variants.iter().any(|pin|journal::pinned(pin).ok().and_then(|b|serde_json::from_slice::<NativeModelVariant>(&b).ok()).is_some_and(|v|ids.contains(&v.source_agent_id))) {supersedes.push(old.proof.sha256);}
    }
    let record=Admission{version:1,phase:Phase::Prepared,execution_host_id:owner.host_id.clone(),intent:pin.clone(),proof:proof_pin.clone(),descriptor,variants,retirement,supersedes};
    journal::save(&owner.platform_root,&record)?;
    apply(owner,&record)?;
    if let Some(actor)=owner.agent_activation_service(){actor.release_qualification_fence(&plan.slots.iter().map(|s|s.id.clone()).collect::<Vec<_>>(),plan.address)?;actor.release_pending_qualification_job(&intent.job_id)?;}
    Ok(None)
}

impl NativeOwnerConnectorJobHost {
    pub(in crate::service) fn restore_local_admissions(&self)->io::Result<()> {
        let owner=self.owner()?;
        for record in journal::records(&owner.platform_root,&owner.host_id)? {
            if !record.registry_matches()? {continue;}
            let all=journal::records(&owner.platform_root,&owner.host_id)?;
            if all.iter().any(|new|new.phase!=Phase::Prepared&&new.supersedes.contains(&record.proof.sha256)) {continue;}
            if record.phase!=Phase::Committed {
                let intent:NativeConnectorJobIntent=serde_json::from_slice(&journal::pinned(&record.intent)?)?;
                verify(self,&intent,&record.intent,&record.proof)?;
            }
            // Metadata only. No lifecycle RPC, model load, prompt, goal or tool
            // replay occurs while restoring a committed selection.
            apply(&owner,&record)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retirement_recovers_pending_and_crash_before_prepared_without_replaying_a_trial() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();private_fs::restrict(&root).unwrap();
        let process=NativeServiceProcessReceipt{version:1,operation_id:uuid::Uuid::new_v4().to_string(),service_id:"fixture-pool".into(),descriptor_sha256:Sha256Digest::hash(b"descriptor"),engine_identity_sha256:Sha256Digest::hash(b"engine"),process_id:123,start_identity:"boot:456".into()};
        let owner=json!({"operation_id":process.operation_id,"pid":123,"boot_id":"boot","start_ticks":"456"});
        let mut calls=vec![];
        let pending=retire_qualified(&root,"pool",&process,|request|{calls.push(request["action"].as_str().unwrap().to_owned());Ok(if request["action"]=="status" {json!({"service_owner":owner,"service_live":true})} else {json!({"stopped":false,"service_live":true,"spawn_unresolved":false})})}).unwrap();
        assert!(pending.is_none());assert_eq!(calls,["status","stop"]);assert!(root.join("local-admission-retirement-intent.json").exists());
        // Simulates process death/previous stop before Prepared publication.
        let recovered=retire_qualified(&root,"pool",&process,|request|Ok(if request["action"]=="status" {json!({"service_owner":owner,"service_live":false})} else {json!({"stopped":true,"service_live":false,"spawn_unresolved":false})})).unwrap().unwrap();
        let retirement:Value=serde_json::from_slice(&pinned(&recovered).unwrap()).unwrap();
        assert_eq!(retirement["process_sha256"],json!(digest(&serde_json::to_value(&process).unwrap()).unwrap()),"Retirement and admission journal share exact canonical process lineage");
        let retry=retire_qualified(&root,"pool",&process,|_|panic!("Completed retirement cannot call model start, trial or even stop again")).unwrap().unwrap();
        assert_eq!(recovered.sha256,retry.sha256);
        let mut changed=process;changed.process_id=124;assert!(retire_qualified(&root,"pool",&changed,|_|panic!("Changed authority rejected before effects")).is_err());
    }
}
