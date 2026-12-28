//! Explicit Send/Resume continuations use the existing activation journal.
use super::*;
use crate::service::owner::connections::activation::NativeOwnerStartIntent;
use local_ai_core::Sha256Digest;

fn fingerprint(chat:&ChatRecord, selection:Sha256Digest)->io::Result<Sha256Digest> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(&json!({"selection":selection,"id":chat.id,"host":chat.host_id,"agent":chat.agent_id,"conversation":chat.conversation_id,"target":chat.target,"model":chat.model,"preferences":chat.preferences})).map_err(io::Error::other)?))
}
impl OwnerApi {
    pub(in crate::service::owner) fn activation_intent(&self,binding:&NativeChatIngressBinding,chat:&ChatRecord,owner_request_id:String)->io::Result<Option<NativeOwnerStartIntent>> {
        let selection=match binding.coordinator.chat_model_selection(chat) {
            Ok(selection)=>selection,
            Err(error) if error.kind()==io::ErrorKind::Unsupported=>return Ok(None),
            Err(error)=>return Err(error),
        };
        selection.check(chat)?;
        let agent=selection.variant.agent()?;
        let Some(crate::native_launch_authority::NativeLaunchSelection::Registered {registry_root,agent_id,expected_config_hash})=&agent.launch_authority else {return Ok(None)};
        let connection=agent.connection_id.as_deref().unwrap_or(&selection.variant.startup.defaults.connection_id);
        let (agent_root,connector_root)=self.native_control_roots().map_err(|(_,v)|io::Error::other(v.to_string()))?;
        if crate::service::owner::connections::remote_connection(&connector_root,connection)? {
            if registry_root.canonicalize()?!=agent_root.canonicalize()? {return Err(io::Error::other("Remote slot registry differs from the desktop authority"));}
            let authority=crate::native_agent_authority::NativeAgentAuthority::select(
                crate::native_agent_authority::NativeAgentSelection::Registered{registry_root:registry_root.clone(),agent_id:agent_id.clone(),expected_config_hash:*expected_config_hash},
                self.host_id.clone(),connection.into(),agent.model.clone()).map_err(io::Error::other)?;
            let row=authority.inspect().map_err(io::Error::other)?;
            if !row.enabled {return Err(io::Error::other("Enable the selected remote slot before starting work"));}
            // The registered lease and connector readiness are still checked by
            // the normal worker factory. SSH models are owned by setup, rather
            // than by the local-device activation actor.
            return Ok(None);
        }
        let service=self.agent_activation_service().ok_or_else(||io::Error::other("Registered model lifecycle is not attached"))?;
        if agent_id!=&agent.agent_id || registry_root.canonicalize()?!=service.registry_root().canonicalize()? {
            return Err(io::Error::other("Saved model variant belongs to another registered lifecycle"));
        }
        let connection=agent.connection_id.as_deref().unwrap_or(&selection.variant.startup.defaults.connection_id);
        service.verify_startup_member(agent,connection,*expected_config_hash)?;
        Ok(Some(NativeOwnerStartIntent {chat_id:chat.id.clone(),selection_sha256:fingerprint(chat,selection.identity()?)?,agent_id:agent.agent_id.clone(),config_hash:*expected_config_hash,owner_request_id,stop_fence:binding.coordinator.stop_control_token(chat)?}))
    }
    pub(super) fn defer_registered_owner_start(&self,binding:&NativeChatIngressBinding,chat:&ChatRecord,root:&std::path::Path,reservation:&NativeChatLaunchReservation)->io::Result<bool> {
        let original_fence=binding.coordinator.reserved_stop_control_token(chat,reservation)?;
        let request=first_eligible_owner_prompt(&root.join("owner-prompts.sqlite"),root,chat).map_err(io::Error::other)?
            .map(|p|p.client_request_id).unwrap_or_else(||uuid::Uuid::new_v4().to_string());
        let Some(mut intent)=self.activation_intent(binding,chat,request)? else {return Ok(false)};
        intent.stop_fence=Some(original_fence.clone());
        let service=self.agent_activation_service().ok_or_else(||io::Error::other("Registered model lifecycle unavailable"))?;
        let previous=service.owner_start_waiters()?;
        for entry in previous["entries"].as_array().ok_or_else(||io::Error::other("Activation continuation journal unavailable"))? {
            let old:NativeOwnerStartIntent=serde_json::from_value(entry["waiter"]["intent"].clone()).map_err(io::Error::other)?;
            if old.chat_id==chat.id && old.stop_fence.as_ref().is_none_or(|fence|fence.precedes_stop(&original_fence)) {
                service.cancel_owner_start(&old)?;
            }
        }
        let result=service.ensure_activation(&intent.agent_id,intent.config_hash)?;
        let job=result["job"]["id"].as_str().ok_or_else(||io::Error::other("Activation job identity unavailable"))?;
        service.defer_owner_start(job,intent.clone())?;
        if !binding.coordinator.reserved_stop_control_token(chat,reservation).is_ok_and(|fence|fence==original_fence) {
            service.cancel_owner_start(&intent)?;
            return Err(io::Error::new(io::ErrorKind::Interrupted,"Owner Stop cancelled the deferred launch"));
        }
        Ok(true)
    }
    pub(in crate::service) fn tick_pending_owner_starts(&self)->io::Result<()> {
        let Some(service)=self.agent_activation_service() else {return Ok(())};
        let Some(binding)=self.chat_ingress() else {return Ok(())};
        let entries=service.owner_start_waiters()?;
        for entry in entries["entries"].as_array().ok_or_else(||io::Error::other("Activation continuation journal unavailable"))? {
            if entry["ready"]!=true {continue;}
            let job=entry["job_id"].as_str().ok_or_else(||io::Error::other("Activation continuation identity unavailable"))?;
            let intent:NativeOwnerStartIntent=serde_json::from_value(entry["waiter"]["intent"].clone()).map_err(io::Error::other)?;
            let (pre_chat,_)=self.selected_chat(&intent.chat_id).map_err(|_|io::Error::other("Deferred owner chat unavailable"))?;
            let current=self.activation_intent(&binding,&pre_chat,intent.owner_request_id.clone())?;
            if current.as_ref()!=Some(&intent) {
                service.reconcile_owner_start_required(job,&intent)?;continue;
            }
            let launch={
                let _gate=self.ingress_gate.lock().map_err(|_|io::Error::other("Owner lifecycle unavailable"))?;
                let (chat,_)=self.selected_chat(&intent.chat_id).map_err(|_|io::Error::other("Deferred owner chat unavailable"))?;
                let current=self.activation_intent(&binding,&chat,intent.owner_request_id.clone())?;
                if chat.state!=RecordState::Active || current.as_ref()!=Some(&intent) {
                    continue;
                }
                let active=binding.coordinator.snapshot(&chat)?.is_some_and(|s|s.preparing || s.thread.as_ref().is_some_and(|t|matches!(t.thread_state,crate::native_chat_dispatch::ThreadState::Starting|crate::native_chat_dispatch::ThreadState::Running)));
                if active {continue;}
                let root=self.registry.lock().map_err(|_|io::Error::other("Owner registry unavailable"))?.chat_resource_root(&chat.id).map_err(io::Error::other)?;
                let Some(fence)=intent.stop_fence.as_ref() else {continue};
                let reservation=match binding.coordinator.reserve_start_if_stop_unchanged(&chat,fence) {Ok(reservation)=>reservation,Err(_)=>continue};
                (chat,root,reservation)
            };
            // Active/preparing workers leave the continuation pending, not
            // claimed. Claim only after a settled launch was actually reserved.
            // Actor I/O stays outside the owner ingress gate. Stop after this
            // point still cancels the original reservation and exact waiter.
            // Busy/yielding/unknown old inference remains pending. Preparation
            // cannot launch a model and must succeed before claiming the intent.
            let prepared=match self.prepare_retained_ready(&binding,&launch.0,&launch.1,&launch.2) {Ok(request)=>request,Err(_)=>continue};
            let token=match service.claim_owner_start(job,&intent) {Ok(token)=>token,Err(_)=>continue};
            // Stop can now cancel the durable waiter and the coordinator fence.
            // An ambiguous failed launch remains claimed for reconciliation.
            if self.start_prepared_retained(&binding,launch.2,prepared).is_ok() {
                let _=service.settle_owner_start(job,&intent,&token);
            }
        }
        Ok(())
    }
    pub(super) fn project_pending_activation(&self,chat:&ChatRecord,result:&mut Value) {
        if result["phase"] == "stopping" {
            return;
        }
        let Some(service)=self.agent_activation_service() else {return};
        let Ok(waiters)=service.owner_start_waiters() else {return};
        let Some(entry)=waiters["entries"].as_array().and_then(|entries|entries.iter().find(|entry|entry["waiter"]["intent"]["chat_id"]==chat.id)) else {return};
        result["runtime_activation"]=entry.clone();
        result["can_stop"]=json!(true);
        if result["startup_reason"].is_null() {
            result["phase"]=json!(if entry["needs_reconciliation"]==true {"needs_reconciliation"} else {"waiting_model"});
        }
    }
}
