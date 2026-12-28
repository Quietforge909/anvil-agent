//! Read-only owner projection of the startup roster that was already verified.
//! This is not a second profile store and never grants model/device readiness.
use super::OwnerApi;
use crate::{native_chat_startup::{NativeChatStartupAgent,NativeStartupCommunication},
    owner_ui_registry::ModelProfileReference};
use std::{collections::BTreeMap,sync::Arc};

#[derive(Clone)]
pub struct NativeOwnerRuntimeRoster {
    /// Exact, verified startup source. Component factories have no production source.
    pub startup_source: Option<crate::native_runtime_profile::NativeSupportingEvidence>,
    pub agent_services: BTreeMap<String, crate::native_runtime_profile::NativeSupportingEvidence>,
    pub default_agent_id:String,
    pub agents:BTreeMap<String,NativeChatStartupAgent>,
}
impl super::NativeChatIngressBinding {
    /// UI projection only: no default resolution or executable validation.
    pub(in crate::service) fn retained_pinned_chat_agent(&self,chat:&crate::owner_ui_registry::ChatRecord)->Option<(ModelProfileReference,String)> {
        let selection=self.coordinator.retained_chat_model_selection(chat).ok()??;
        let agent=selection.variant.agent().ok()?;
        Some((agent.model.clone(),agent.connection_id.clone().unwrap_or_else(||selection.variant.startup.defaults.connection_id.clone())))
    }
    pub(in crate::service) fn new_chat_agent(&self,id:&str)->Option<(ModelProfileReference,String)> {
        match self.coordinator.model_defaults() {
            Ok(Some(default)) if default.logical_agent_id==id=>self.coordinator.model_catalog().ok()?.into_iter().find(|v|v.id==default.variant_id&&v.available).map(|v|(v.model,v.connection_id)),
            // No implicit default does not revoke an explicit configured slot.
            // This lookup uses only the exact requested ID and never chooses
            // another agent when the former initial profile was retired.
            Ok(None)=>self.configured_agent(id),
            Ok(Some(_))=>self.configured_agent(id),
            Err(e) if e.kind()==std::io::ErrorKind::Unsupported=>self.configured_agent(id),
            Err(_)=>None,
        }
    }
    pub(in crate::service) fn pinned_chat_agent(&self,chat:&crate::owner_ui_registry::ChatRecord)->Option<(ModelProfileReference,String)> {
        match self.coordinator.chat_model_selection(chat) {
            Ok(selection)=>{let agent=selection.variant.agent().ok()?;Some((agent.model.clone(),agent.connection_id.clone().unwrap_or_else(||selection.variant.startup.defaults.connection_id.clone())))},
            Err(e) if e.kind()==std::io::ErrorKind::Unsupported=>self.configured_agent(&chat.agent_id),
            Err(_)=>None,
        }
    }
    pub(in crate::service) fn configured_agent(&self,id:&str)->Option<(ModelProfileReference,String)> {
        match self.coordinator.logical_agents() {
            Ok(agents)=>{let agent=agents.into_iter().find(|a|a.agent_id==id)?;let connection=agent.connection_id.unwrap_or_else(||self.connection_id.clone());
                if !self.coordinator.model_catalog().ok()?.iter().any(|v|v.available&&v.execution_agent_id==id&&v.model==agent.model&&v.connection_id==connection){return None;}
                return Some((agent.model,connection));},
            Err(e) if e.kind()==std::io::ErrorKind::Unsupported=>{},
            Err(_)=>return None,
        }
        self.startup_configured_agent(id)
    }
    /// Constructor proof only: saved startup metadata remains immutable even
    /// when a later admitted slot supplies the current new-chat profile.
    pub(in crate::service) fn startup_configured_agent(&self,id:&str)->Option<(ModelProfileReference,String)> {
        if let Some(roster)=&self.runtime_roster {
            let agent=roster.agents.get(id)?;
            return Some((agent.model.clone(),agent.connection_id.clone().unwrap_or_else(||self.connection_id.clone())));
        }
        // Focused component factories retain their explicit original default;
        // absence of a production roster never invents additional agents.
        (id==self.initial_agent_id).then(||(self.initial_model.clone(),self.connection_id.clone()))
    }
}
impl OwnerApi {
    pub(in crate::service) fn prepare_native_agent_activations(self:&Arc<Self>)->std::io::Result<Option<Arc<super::NativeAgentActivationService>>> {
        let invalid=|message|std::io::Error::other(message);
        let ingress=self.chat_ingress().ok_or_else(||invalid("Attach the verified runtime before activation"))?;
        let roster=ingress.runtime_roster.as_ref().ok_or_else(||invalid("Verified startup roster unavailable"))?;
        let (registry,_)=self.native_control_roots().map_err(|_|invalid("Selected native registry unavailable"))?;
        let host=super::connections::activation::NativeOwnerActivationHost::new(self,&self.platform_root.join("native-agent-bindings"))?;
        let variants=ingress.coordinator.owner_service_variants(true)?;
        let mut descriptors=BTreeMap::new();let mut owner_ids=std::collections::BTreeSet::new();
        for variant in &variants {if !variant.startup.agent_services.is_empty(){owner_ids.insert(variant.source_agent_id.clone());descriptors.extend(variant.startup.agent_services.clone());}}
        for (id,pin) in &roster.agent_services {let d:super::NativeAgentServiceDescriptor=serde_json::from_slice(&crate::native_model_admission::pinned(pin)?)?;if !d.members.iter().any(|m|owner_ids.contains(&m.agent_id)){descriptors.insert(id.clone(),pin.clone());}}
        let service=super::NativeAgentActivationService::open(&self.platform_root.join("agent-activations"),registry,self.host_id.clone(),descriptors,host)?;
        for admission in crate::native_model_admission::effective_records(&self.platform_root,&self.host_id)? {
            let d:super::NativeAgentServiceDescriptor=serde_json::from_slice(&crate::native_model_admission::pinned(&admission.descriptor)?)?;
            if d.members.iter().any(|m|owner_ids.contains(&m.agent_id)){continue;}
            service.admit_descriptor(&admission.descriptor)?;
        }
        Ok(Some(service))
    }
    pub(in crate::service) fn agent_activation_service(&self)->Option<Arc<super::connections::activation::NativeAgentActivationService>> {
        self.agent_activations.lock().ok()?.clone()
    }
    pub(in crate::service) fn attach_agent_activation_service(&self,service:Arc<super::NativeAgentActivationService>)->std::io::Result<()> {
        let invalid=|message|std::io::Error::other(message);
        let ingress=self.chat_ingress().ok_or_else(||invalid("Attach the verified native runtime before activation"))?;
        let expected=ingress.coordinator.desktop_state_root().join("agent-activations");
        let (registry,_)=self.native_control_roots().map_err(|_|invalid("Native activation authority is unavailable"))?;
        if service.root().canonicalize()?!=expected.canonicalize()? || !activation_registry_identity(service.registry_root(),&registry)?
            || service.execution_host_id()!=self.host_id {
            return Err(invalid("Native activation belongs to another selected desktop or registry"));
        }
        let mut slot=self.agent_activations.lock().map_err(|_|invalid("Native activation selection unavailable"))?;
        if slot.is_some(){return Err(invalid("Native activation already selected"));}
        *slot=Some(service);Ok(())
    }
    pub(in crate::service) fn prepare_native_skill_comparisons(self: &Arc<Self>)->std::io::Result<Arc<super::NativeSkillComparisonService>> {
        let invalid=|message|std::io::Error::other(message);
        let ingress=self.chat_ingress().ok_or_else(||invalid("Attach the verified native runtime before skill comparisons"))?;
        let roster=ingress.runtime_roster.as_ref().ok_or_else(||invalid("Verified native startup roster unavailable"))?;
        let pin=roster.startup_source.as_ref().ok_or_else(||invalid("Exact native startup source unavailable"))?;
        let manifest=crate::native_chat_startup::verified_native_chat_manifest(pin,&self.platform_root,&self.host_id)?;
        let executor=super::skills::comparisons::NativeForegroundSkillComparisonExecutor::new(self,manifest)?;
        super::NativeSkillComparisonService::new(ingress.coordinator.desktop_state_root().join("skill-comparisons"),executor)
    }
    pub(in crate::service) fn runtime_roster(&self)->Option<Arc<NativeOwnerRuntimeRoster>> {
        self.chat_ingress()?.runtime_roster.clone()
    }
    pub(in crate::service) fn selected_native_service(&self,id:&str)->std::io::Result<crate::native_runtime_profile::NativeSupportingEvidence> {
        if let Some(ingress)=self.chat_ingress(){for variant in ingress.coordinator.owner_service_variants(false)? {if let Some(pin)=variant.startup.agent_services.get(id){return Ok(pin.clone());}}}
        if let Some(pin)=self.runtime_roster().and_then(|r|r.agent_services.get(id).cloned()) {return Ok(pin);}
        let mut selected=None;
        for admission in crate::native_model_admission::records(&self.platform_root,&self.host_id)? {
            let value:serde_json::Value=serde_json::from_slice(&crate::native_model_admission::pinned(&admission.descriptor)?)?;
            if value["service_id"]==id {
                if selected.is_some(){return Err(std::io::Error::other("Ambiguous committed native service identity"));}
                selected=Some(admission.descriptor);
            }
        }
        selected.ok_or_else(||std::io::Error::other("Service has no exact committed native descriptor"))
    }
    pub(in crate::service) fn selected_native_service_agent(&self,service_id:&str,id:&str)->std::io::Result<NativeChatStartupAgent> {
        if let Some(ingress)=self.chat_ingress(){for variant in ingress.coordinator.owner_service_variants(false)? {if variant.startup.agent_services.contains_key(service_id)&&variant.source_agent_id==id{return Ok(variant.agent()?.clone());}}}
        let mut selected=None;
        for admission in crate::native_model_admission::records(&self.platform_root,&self.host_id)? {
            let descriptor:serde_json::Value=serde_json::from_slice(&crate::native_model_admission::pinned(&admission.descriptor)?)?;
            if descriptor["service_id"]!=service_id {continue;}
            for pin in admission.variants {
                let variant:crate::native_chat_startup::NativeModelVariant=serde_json::from_slice(&crate::native_model_admission::pinned(&pin)?)?;
                let agent=variant.agent()?;
                if agent.agent_id==id {
                    if selected.is_some(){return Err(std::io::Error::other("Ambiguous committed native member identity"));}
                    selected=Some(agent.clone());
                }
            }
        }
        if let Some(agent)=selected {return Ok(agent);}
        if self.runtime_roster().is_some_and(|r|r.agent_services.contains_key(service_id)) {
            if let Some(agent)=self.runtime_roster().and_then(|r|r.agents.get(id).cloned()) {
                if matches!(agent.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Registered{..})){return Ok(agent);}
            }
        }
        Err(std::io::Error::other("Native member has no exact full model variant for this service"))
    }
    pub(in crate::service) fn native_agent_model(&self,id:&str)->Option<ModelProfileReference> {
        self.chat_ingress()?.configured_agent(id).map(|(model,_)|model)
    }
    pub(in crate::service) fn native_communication_scope(&self,id:&str,project:Option<local_ai_core::ProjectId>)->Option<String> {
        let ingress=self.chat_ingress()?;
        let agent=match ingress.coordinator.logical_agents() {
            Ok(agents)=>agents.into_iter().find(|agent|agent.agent_id==id)?,
            Err(e) if e.kind()==std::io::ErrorKind::Unsupported=>self.runtime_roster()?.agents.get(id)?.clone(),
            Err(_)=>return None,
        };
        let scopes=match &agent.resources.communication {
            NativeStartupCommunication::Disabled=>return None,
            NativeStartupCommunication::OwnerRouted{scopes}|NativeStartupCommunication::Registered{scopes,..}=>scopes,
        };
        scopes.iter().find(|scope|scope.source_project_id==project).map(|scope|scope.scope.clone())
    }
}

/// An empty first-use actor selects a future registry, not a registered slot.
/// Compare that exact path without initializing a DB or inventing authority.
fn activation_registry_identity(actual:&std::path::Path,expected:&std::path::Path)->std::io::Result<bool> {
    if actual.try_exists()?&&expected.try_exists()? {return Ok(actual.canonicalize()?==expected.canonicalize()?);}
    if actual!=expected||!expected.is_absolute()||expected.components().any(|c|matches!(c,std::path::Component::ParentDir|std::path::Component::CurDir)) {return Ok(false);}
    let mut ancestor=expected;
    while !ancestor.try_exists()? {ancestor=ancestor.parent().ok_or_else(||std::io::Error::other("Future activation registry lacks an existing selected ancestor"))?;}
    if !local_ai_host::is_canonical_path(ancestor)?||!local_ai_host::private_fs::is_owner_private(ancestor)? {return Err(std::io::Error::other("Future activation registry ancestor must retain canonical private owner custody"));}
    local_ai_host::filesystem::Root::open(ancestor)?;
    Ok(true)
}

#[cfg(test)]
mod activation_registry_tests {
    use super::*;
    #[test]
    fn first_use_empty_actor_registry_identity_is_read_only_and_cannot_select_another_root() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();
        local_ai_host::private_fs::restrict(&root).unwrap();
        let selected=root.join("owner-control").join("agents");
        assert!(activation_registry_identity(&selected,&selected).unwrap());
        assert!(!selected.exists());assert!(!root.join("owner-control").exists(),"Boot identity checking never creates registry directories, DBs or slots");
        assert!(!activation_registry_identity(&root.join("other-agents"),&selected).unwrap());
        assert!(!activation_registry_identity(std::path::Path::new("agents"),std::path::Path::new("agents")).unwrap());
        let existing=root.join("existing");local_ai_host::private_fs::create_directory(&existing).unwrap();
        assert!(activation_registry_identity(&existing,&existing).unwrap());
        assert!(!activation_registry_identity(&existing,&selected).unwrap());
    }
}

#[cfg(test)]
mod explicit_new_chat_selection_tests {
    use super::*;
    use crate::{native_chat_coordinator::{NativeChatCoordinator,NativeChatWorkerFactory,NativeChatWorkerStartRequest},native_chat_startup::{NativeModelChoice,NativeModelDefaults}};
    use local_ai_core::Sha256Digest;
    use serde_json::json;
    use std::io;
    struct RetiredDefault {selected:NativeChatStartupAgent,registry:std::path::PathBuf,hash:Sha256Digest}
    impl NativeChatWorkerFactory for RetiredDefault {
        fn model_defaults(&self)->io::Result<Option<NativeModelDefaults>>{Ok(None)}
        fn logical_agents(&self)->io::Result<Vec<NativeChatStartupAgent>>{Ok(vec![self.selected.clone()])}
        fn model_catalog(&self)->io::Result<Vec<NativeModelChoice>>{
            let a=&self.selected;let authority=crate::native_agent_authority::NativeAgentAuthority::select(crate::native_agent_authority::NativeAgentSelection::Registered{registry_root:self.registry.clone(),agent_id:a.agent_id.clone(),expected_config_hash:self.hash},"H1".into(),a.connection_id.clone().unwrap(),a.model.clone()).map_err(io::Error::other)?;
            let enabled=authority.inspect().map_err(io::Error::other)?.enabled;
            Ok(vec![NativeModelChoice{id:Sha256Digest::hash(b"explicit selected paired source"),execution_agent_id:a.agent_id.clone(),connection_id:a.connection_id.clone().unwrap(),model:a.model.clone(),behavior_profile_id:a.behavior_profile.id.clone(),runtime_manifest_sha256:a.runtime_manifest.sha256,inference_recipe_sha256:a.inference_recipe.sha256,available:enabled,unavailable_reason:(!enabled).then(||"Owner disabled this selected slot".into())}])
        }
        fn prepare(&self,_:&NativeChatWorkerStartRequest)->io::Result<crate::native_chat_worker::NativeChatWorkerConfig>{panic!("Selecting a new-chat model must not start inference")}
    }
    #[test]
    fn explicit_registered_agent_survives_retired_initial_default_without_picking_a_fallback(){
        let(_temp,manifest,_)=crate::native_chat_startup::tests::fixture();let original=manifest.agents[0].clone();let root=manifest.platform_config.state.directory.clone();let registry=root.join("selected-agents");let slot=json!({"id":"D2","connection_id":"paired-source","gpu":"W1","profile":"selected-new-profile","context_tokens":65536,"role":"worker","temporary":false});let hash=crate::agents::slot_configuration_identity(&slot).unwrap();crate::agents::create_slot_if_absent(&registry,slot).unwrap();crate::agents::execute(&registry,&serde_json::to_vec(&json!({"action":"enable","id":"D2","enabled":true})).unwrap()).unwrap();
        let mut selected=original.clone();selected.agent_id="D2".into();selected.connection_id=Some("paired-source".into());selected.model.profile_id="selected-new-profile".into();selected.model.context_tokens=65536;selected.launch_authority=Some(crate::native_launch_authority::NativeLaunchSelection::Registered{registry_root:registry.clone(),agent_id:"D2".into(),expected_config_hash:hash});
        let expected=selected.model.clone();let coordinator=Arc::new(NativeChatCoordinator::new("H1".into(),root.clone(),Arc::new(RetiredDefault{selected,registry:registry.clone(),hash})).unwrap());
        let binding=super::super::NativeChatIngressBinding{coordinator,initial_agent_id:original.agent_id.clone(),initial_model:original.model.clone(),general_working_directory:manifest.defaults.general_working_directory,owner_iana_zone:"America/Phoenix".into(),initial_access:crate::owner_ui_registry::OwnerAccessMode::Full,initial_thinking:crate::owner_ui_registry::OwnerThinkingEffort::High,connection_id:manifest.defaults.connection_id,owner_library:None,runtime_roster:None};
        assert!(binding.coordinator.model_defaults().unwrap().is_none(),"The old initial default is absent/retired");assert_eq!(binding.new_chat_agent("D2"),Some((expected,"paired-source".into())));assert!(binding.new_chat_agent(&original.agent_id).is_none());assert!(binding.new_chat_agent("D9").is_none());assert!(binding.new_chat_agent("").is_none(),"No agent is selected implicitly");
        crate::agents::execute(&registry,&serde_json::to_vec(&json!({"action":"enable","id":"D2","enabled":false})).unwrap()).unwrap();assert!(binding.new_chat_agent("D2").is_none(),"An explicit selection cannot reactivate a disabled slot");
    }
}
