//! Ordinary owner Setup publishes configuration from real engine readiness.
//! Optional task qualification is separate and supplies no launch permission.
use super::*;
use super::super::super::activation::{NativeAgentServiceDescriptor,NativeAgentServiceMember,NativeServiceReadiness};

pub(super) fn restore(host:&NativeOwnerConnectorJobHost,owner:&Arc<OwnerApi>,intent:&NativeConnectorJobIntent,root:&Path,plan:&Plan)->io::Result<Option<NativeConnectorQualificationObservation>> {
    let Some(bytes)=read_private(root,"owner-ready.json")? else {return Ok(None)};
    let value:Value=serde_json::from_slice(&bytes)?;
    let variants:Vec<NativeModelVariant>=serde_json::from_value(value["variants"].clone())?;
    if intent.source.local_transport.is_some() {
        let process=plan.process.as_ref().ok_or_else(||error("Setup process observation is absent"))?;
        if admission::retire_qualified(root,&plan.pool_id,process,|r|host.model_call(intent,r))?.is_none(){return Ok(Some(pending("Settling the temporary setup engine before normal chat startup")));}
    } else if intent.source.component_transport.is_none() {
        let observed=host.model_call(intent,&json!({"action":"status","pool_id":plan.pool_id,"gpu":plan.configuration["gpu"],"allocation":false}))?;
        if observed["service_live"]!=true||observed["healthy"]!=true {return Ok(Some(pending("The saved remote model is offline; its configuration remains saved")));}
        let process=plan.process.as_ref().ok_or_else(||error("Saved remote process is absent"))?;
        if observed["service_owner"]["operation_id"]!=process.operation_id||observed["service_owner"]["pid"].as_u64()!=Some(u64::from(process.process_id))||observed["identity"]["configuration"]!=plan.configuration {return Err(error("Remote model changed since this setup; its saved configuration is preserved"));}
        let port=observed["identity"]["owner_service_port"].as_u64().and_then(|v|u16::try_from(v).ok()).ok_or_else(||error("Remote model port is absent"))?;
        let runtime=host.runtime(&intent.job_id)?;let mut runtime=runtime.lock().map_err(error)?;
        if !runtime.tunnel.as_mut().map(|t|t.running().map_err(rpc_error)).transpose()?.unwrap_or(false) {
            runtime.tunnel=Some(NativeSshTunnel::open(&intent.connector_registry_root,intent.connection["id"].as_str().unwrap(),&intent.connection["configuration"],plan.address,port).map_err(rpc_error)?);
        }
    }
    let ingress=owner.chat_ingress().ok_or_else(||error("Owner chat service is unavailable"))?;
    let prior=if intent.source.local_transport.is_none(){ingress.coordinator.owner_service_variants(false)?}else{vec![]};
    for variant in &variants {ingress.coordinator.publish_owner_variant(variant)?;}
    // Existing chats retain their chosen model. An owner-requested setup of
    // that same saved slot refreshes only its live connector/generation.
    for variant in &variants {
        let new=variant.agent()?;
        let loaded:crate::native_inference_recipe::NativeInferenceRecipe=serde_json::from_slice(&pinned(&new.inference_recipe)?)?;
        for previous in &prior {
            let old=previous.agent()?;
            if old.agent_id!=new.agent_id||old.model!=new.model||old.connection_id!=new.connection_id
                ||serde_json::to_value(&old.launch_authority)?!=serde_json::to_value(&new.launch_authority)?
                ||old.inference_recipe.sha256==new.inference_recipe.sha256 {continue;}
            let mut refreshed:crate::native_inference_recipe::NativeInferenceRecipe=serde_json::from_slice(&pinned(&old.inference_recipe)?)?;
            refreshed.attachment=loaded.attachment.clone();refreshed.readiness_source=loaded.readiness_source.clone();refreshed.runtime_source=loaded.runtime_source.clone();refreshed.connector_address=loaded.connector_address;refreshed.adapter.llama_cpp_slot=loaded.adapter.llama_cpp_slot;
            let derived=admission::immutable(root,&format!("rebind-{}-{}.json",old.agent_id,old.inference_recipe.sha256),&refreshed)?;
            if let Some(bound)=ingress.coordinator.effective_runtime_recipe(&old.agent_id,old.inference_recipe.sha256)? {
                if bound.sha256==derived.sha256 {continue;}
                ingress.coordinator.remove_runtime_recipe_if_current(&old.agent_id,old.inference_recipe.sha256,&bound)?;
            }
            ingress.coordinator.install_runtime_recipe(&old.agent_id,old.inference_recipe.sha256,&derived)?;
        }
    }
    if let Some(pin)=value.get("descriptor").filter(|v|!v.is_null()) {
        let pin:NativeSupportingEvidence=serde_json::from_value(pin.clone())?;
        let actor=owner.agent_activation_service().ok_or_else(||error("Local model lifecycle is unavailable"))?;
        actor.publish_owner_descriptor(&pin)?;
        actor.release_qualification_fence(&plan.slots.iter().map(|s|s.id.clone()).collect::<Vec<_>>(),plan.address)?;
        actor.release_pending_qualification_job(&intent.job_id)?;
    }
    Ok(Some(NativeConnectorQualificationObservation::Ready{readiness:NativeSupportingEvidence{path:root.join("owner-ready.json"),sha256:Sha256Digest::hash(&bytes)},profile_sha256:intent.source.model_registration.sha256}))
}

pub(super) fn finish(host:&NativeOwnerConnectorJobHost,owner:&Arc<OwnerApi>,intent:&NativeConnectorJobIntent,root:&Path,seed:&Seed,plan:&Plan)->io::Result<NativeConnectorQualificationObservation> {
    let ready=plan.readiness.as_ref().ok_or_else(||error("Actual connector readiness is absent"))?;
    let process=plan.process.as_ref().ok_or_else(||error("Actual setup process is absent"))?;
    let ready_pin=admission::immutable(root,"owner-model-readiness.json",ready)?;
    let mut variants=Vec::new();
    for (index,slot) in plan.slots.iter().enumerate() {
        let mut recipe=seed.recipe.clone();recipe.profile.context_size=slot.context;recipe.attachment.context_size=slot.context;recipe.connector_address=plan.address;recipe.adapter.llama_cpp_slot=Some(index as u32);
        recipe.attachment.runtime_generation=format!("native-qualification-{}",digest(process)?);recipe.attachment.inference_host_process_id=Some(process.process_id);
        recipe.readiness_source=ready_pin.clone();recipe.attachment.readiness_evidence_sha256=ready_pin.sha256;
        recipe.runtime_source=plan.runtime_source.as_ref().unwrap().clone();recipe.attachment.runtime_evidence_sha256=recipe.runtime_source.sha256;
        let mut agent=seed.agent.clone();agent.agent_id=slot.id.clone();agent.connection_id=Some(intent.connection["id"].as_str().unwrap().into());agent.model.context_tokens=slot.context;
        agent.inference_recipe=admission::immutable(root,&format!("owner-recipe-{}.json",slot.id),&recipe)?;
        agent.launch_authority=Some(NativeLaunchSelection::Registered{registry_root:intent.agent_registry_root.clone(),agent_id:slot.id.clone(),expected_config_hash:slot.config_hash});
        let mut startup=seed.startup.clone();startup.setup_only=false;startup.defaults.initial_agent_id=slot.id.clone();startup.defaults.initial_model=agent.model.clone();startup.defaults.connection_id=intent.connection["id"].as_str().unwrap().into();startup.agents=vec![agent];startup.agent_services.clear();startup.profile_catalog_sources.clear();
        variants.push(NativeModelVariant{version:1,source_sha256:intent.source.startup_source.sha256,startup,source_agent_id:slot.id.clone()});
    }
    let descriptor=if let Some(local)=&intent.source.local_transport {
        let members=variants.iter().zip(&plan.slots).map(|(v,s)|{let a=v.agent()?;Ok(NativeAgentServiceMember{agent_id:s.id.clone(),connection_id:intent.connection["id"].as_str().unwrap().into(),gpu:s.gpu.clone(),config_hash:s.config_hash,model:a.model.clone(),runtime_manifest_sha256:a.runtime_manifest.sha256,inference_recipe_sha256:a.inference_recipe.sha256,behavior_profile_sha256:a.behavior_profile.manifest_sha256})}).collect::<io::Result<Vec<_>>>()?;
        let engine=digest(&seed.recipe.profile.identity)?;let service_id=format!("local-owner-{}",&digest(&(engine,&plan.configuration,&members))?.to_string()[..24]);
        let adapter=local.lifecycle_adapter(&json!({"version":1,"configuration":plan.configuration,"registration_sha256":intent.source.model_registration.sha256,"engine_identity_sha256":engine,"members":members}))?;
        let descriptor=NativeAgentServiceDescriptor{version:1,service_id:service_id.clone(),execution_host_id:owner.host_id.clone(),members,engine_identity_sha256:engine,adapter,readiness:NativeServiceReadiness{address:plan.address,model_alias:seed.recipe.profile.model_alias.clone(),bearer_token_file:None},retained_process:None,retained_process_source:None};
        let pin=admission::immutable(root,&format!("{service_id}.json"),&descriptor)?;
        for variant in &mut variants {variant.startup.agent_services.insert(service_id.clone(),pin.clone());}
        Some(pin)
    } else {None};
    admission::immutable(root,"owner-ready.json",&json!({"version":1,"operation_id":intent.operation_id,"profile_sha256":intent.source.model_registration.sha256,"readiness":ready,"process":process,"descriptor":descriptor,"variants":variants,"full_platform_verified":false}))?;
    restore(host,owner,intent,root,plan)?.ok_or_else(||error("Setup readiness publication is absent"))
}
