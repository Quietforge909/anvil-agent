//! Trusted full-artifact variants, separate from logical chat/Core identity.
//! Browser callers select a catalog digest; they cannot supply runtime paths,
//! model flags, a resized recipe, or a synthetic capacity verification.
use super::*;
use crate::owner_ui_registry::ChatRecord;
use std::io::Write;

fn choose_implicit_registered(logical:&NativeChatStartupAgent,candidates:Vec<NativeModelVariant>)->io::Result<Option<NativeModelVariant>> {
    let mut exact=BTreeMap::new();
    for variant in candidates {
        let agent=variant.agent()?;
        if agent.agent_id==logical.agent_id&&matches!(agent.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Registered{..})) {exact.insert(variant.identity()?,variant);}
    }
    if exact.len()>1 {
        let first=exact.values().next().unwrap().agent()?;
        if exact.values().any(|v|v.agent().is_ok_and(|a|a.model!=first.model||a.connection_id!=first.connection_id||a.launch_authority.as_ref().map(|v|serde_json::to_value(v).ok())!=first.launch_authority.as_ref().map(|v|serde_json::to_value(v).ok()))) {
            // Keep the service available so the owner can select a profile.
            // Conflicting retained definitions cannot provide an implicit choice.
            return Ok(None);
        }
        // Repeated tests retain generations of the same selected profile. Use
        // its latest recorded runtime, without requiring a qualification verdict.
        let rank=|variant:&NativeModelVariant|->i64 {
            let value=(||->io::Result<serde_json::Value>{
                let recipe:NativeInferenceRecipe=serde_json::from_slice(&pinned_read(&variant.agent()?.inference_recipe,true,16*1024*1024)?)?;
                Ok(serde_json::from_slice(&pinned_read(&recipe.readiness_source,true,16*1024*1024)?)?)
            })();
            value.ok().and_then(|v|v["observed_ms"].as_i64()).unwrap_or(0)
        };
        return Ok(exact.into_values().max_by_key(rank));
    }
    Ok(exact.into_values().next())
}

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeModelVariant {
    pub version:u16,
    pub source_sha256:Sha256Digest,
    pub startup:NativeChatStartupManifest,
    pub source_agent_id:String,
}
impl NativeModelVariant {
    pub fn identity(&self)->io::Result<Sha256Digest>{Ok(Sha256Digest::hash(&serde_json::to_vec(self).map_err(convert)?))}
    pub fn agent(&self)->io::Result<&NativeChatStartupAgent>{
        self.startup.agents.iter().find(|a|a.agent_id==self.source_agent_id).ok_or_else(||invalid("Catalog variant source agent is absent"))
    }
    fn validate(&self,root:&Path,host:&str)->io::Result<()> {
        if self.version!=1 || self.source_sha256==Sha256Digest::from_bytes([0;32]) {return Err(invalid("Invalid model variant provenance"));}
        self.startup.validate(root,host)?;
        self.agent()?;
        Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeModelChoice {
    pub id:Sha256Digest,
    pub execution_agent_id:String,
    pub connection_id:String,
    pub model:ModelProfileReference,
    pub behavior_profile_id:String,
    pub runtime_manifest_sha256:Sha256Digest,
    pub inference_recipe_sha256:Sha256Digest,
    pub available:bool,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub unavailable_reason:Option<String>,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeModelDefaults {
    pub version:u16,
    pub execution_host_id:String,
    pub revision:u64,
    pub logical_agent_id:String,
    pub variant_id:Sha256Digest,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeChatModelSelection {
    pub version:u16,
    pub execution_host_id:String,
    pub chat_id:String,
    pub conversation_id:local_ai_core::ConversationId,
    pub revision:u64,
    /// The original logical identity/resources remain the Core lineage.
    pub logical_agent:NativeChatStartupAgent,
    pub variant:NativeModelVariant,
    pub previous_sha256:Option<Sha256Digest>,
    pub owner_request_id:Option<String>,
}
impl NativeChatModelSelection {
    pub fn identity(&self)->io::Result<Sha256Digest>{Ok(Sha256Digest::hash(&serde_json::to_vec(self).map_err(convert)?))}
    pub fn execution_chat(&self,chat:&ChatRecord)->io::Result<ChatRecord>{
        self.check(chat)?;
        let mut execution=chat.clone();
        execution.agent_id=self.variant.source_agent_id.clone();
        Ok(execution)
    }
    pub fn check(&self,chat:&ChatRecord)->io::Result<()> {
        if self.version!=1 || self.revision==0 || self.execution_host_id!=chat.host_id || self.chat_id!=chat.id
            || self.conversation_id!=chat.conversation_id || self.logical_agent.agent_id!=chat.agent_id
            || chat.model.as_ref()!=Some(&self.variant.agent()?.model) {
            return Err(invalid("Saved logical chat/model/profile/context differs from its retained selection; no automatic resize or profile replacement"));
        }
        Ok(())
    }
}
pub(super) struct SelectionStore {root:PathBuf,host:String}
impl SelectionStore {
    pub(super) fn new(root:&Path,host:&str)->Self{Self{root:root.join("native-model-selections"),host:host.into()}}
    fn directory(&self,create:bool)->io::Result<Option<Root>> {
        match std::fs::symlink_metadata(&self.root) {
            Err(e) if e.kind()==io::ErrorKind::NotFound && !create=>return Ok(None),
            Err(e) if e.kind()==io::ErrorKind::NotFound=>private_fs::create_directory(&self.root)?,
            Err(e)=>return Err(e),Ok(_)=>(),
        }
        let root=Root::open(&self.root)?;
        if !private_fs::is_owner_private(root.path())? {return Err(invalid("Model selection state requires private native custody"));}
        Ok(Some(root))
    }
    pub(super) fn read<T:serde::de::DeserializeOwned>(root:&Root,name:&str)->io::Result<Option<T>> {
        let (mut file,before)=match root.open_read(name){Ok(v)=>v,Err(local_ai_host::filesystem::OpenError::Io(e)) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(io::Error::other(e))};
        if before.links!=1 || before.size<0 || before.size>16*1024*1024 || !private_fs::is_owner_private(&root.path().join(name))? {return Err(invalid("Unsafe retained model selection"));}
        let mut bytes=vec![];Read::by_ref(&mut file).take(16*1024*1024+1).read_to_end(&mut bytes)?;
        if bytes.len()>16*1024*1024 || file_state(&file)?!=before {return Err(invalid("Model selection changed during read"));}
        serde_json::from_slice(&bytes).map(Some).map_err(convert)
    }
    pub(super) fn write(root:&Root,name:&str,value:&impl Serialize,new:bool)->io::Result<()> {
        let bytes=serde_json::to_vec(value).map_err(convert)?;
        #[cfg(windows)] {if new{crate::private_state::atomic_new(root,name,&bytes)}else{crate::private_state::atomic_pointer(root,name,&bytes)}}
        #[cfg(not(windows))] {
            let stage=format!(".selection-{}",uuid::Uuid::new_v4());
            let mut file=root.create_private_child(&stage,false).map_err(io::Error::other)?;file.write_all(&bytes)?;file.sync_all()?;drop(file);
            if new && root.path().join(name).try_exists()? {return Err(invalid("Immutable model selection already exists"));}
            std::fs::rename(root.path().join(stage),root.path().join(name))?;private_fs::sync_directory(root.path())
        }
    }
    pub(super) fn lock(root:&Root)->io::Result<std::fs::File> {
        #[cfg(windows)] { return crate::private_state::lock(root); }
        #[cfg(not(windows))] {
        match root.create_private_child(".lock",false){Ok(f)=>{f.sync_all()?;},Err(local_ai_host::filesystem::OpenError::Io(e)) if e.kind()==io::ErrorKind::AlreadyExists=>(),Err(e)=>return Err(io::Error::other(e))}
        let (file,state)=root.open_read(".lock").map_err(io::Error::other)?;
        if state.links!=1 || !private_fs::is_owner_private(&root.path().join(".lock"))? {return Err(invalid("Model selection lock custody changed"));}
        file.lock()?;Ok(file)
        }
    }
    pub(super) fn variants(&self)->io::Result<Vec<NativeModelVariant>> {
        let Some(root)=self.directory(false)? else{return Ok(vec![])};
        let mut result=vec![];
        for entry in std::fs::read_dir(root.path())? {
            let name=entry?.file_name();let Some(name)=name.to_str() else{continue};
            let Some(id)=name.strip_prefix("variant-").and_then(|v|v.strip_suffix(".json")) else{continue};
            let variant:NativeModelVariant=Self::read(&root,name)?.ok_or_else(||invalid("Catalog variant disappeared"))?;
            if variant.identity()?.to_string()!=id {return Err(invalid("Immutable catalog identity changed"));}
            result.push(variant);
        }
        Ok(result)
    }
    pub(super) fn retain_variant(&self,variant:&NativeModelVariant)->io::Result<Sha256Digest>{
        let id=variant.identity()?;let root=self.directory(true)?.unwrap();let _lock=Self::lock(&root)?;
        let name=format!("variant-{id}.json");
        if let Some(current)=Self::read::<NativeModelVariant>(&root,&name)? {if current.identity()?!=id{return Err(invalid("Catalog variant collision"));}}
        else{Self::write(&root,&name,variant,true)?;}
        Ok(id)
    }
    pub(super) fn defaults(&self)->io::Result<Option<NativeModelDefaults>> {
        let Some(root)=self.directory(false)? else{return Ok(None)};
        let value=Self::read::<NativeModelDefaults>(&root,"defaults.json")?;
        if value.as_ref().is_some_and(|v|v.version!=1||v.execution_host_id!=self.host||v.revision==0){return Err(invalid("Default model selection identity changed"));}
        Ok(value)
    }
    pub(super) fn save_defaults(&self,expected:u64,logical:&str,variant:&NativeModelVariant)->io::Result<NativeModelDefaults>{
        crate::owner_ui_registry::validate_agent_id(logical).map_err(convert)?;
        let id=self.retain_variant(variant)?;let root=self.directory(true)?.unwrap();let _lock=Self::lock(&root)?;
        let old=Self::read::<NativeModelDefaults>(&root,"defaults.json")?;
        if old.as_ref().is_some_and(|v|v.version!=1||v.execution_host_id!=self.host||v.revision==0){return Err(invalid("Existing model default belongs to another authority"));}
        if old.as_ref().map_or(0,|v|v.revision)!=expected {return Err(invalid("Default model selection changed; refresh before saving"));}
        let next=NativeModelDefaults{version:1,execution_host_id:self.host.clone(),revision:expected.checked_add(1).ok_or_else(||invalid("Model default revision exhausted"))?,logical_agent_id:logical.into(),variant_id:id};
        Self::write(&root,"defaults.json",&next,old.is_none())?;Ok(next)
    }
    fn chat_name(chat:&ChatRecord)->io::Result<String>{
        let id=uuid::Uuid::parse_str(&chat.id).map_err(convert)?;
        if id.to_string()!=chat.id {return Err(invalid("Invalid model selection chat identity"));}
        Ok(format!("chat-{id}.json"))
    }
    pub(super) fn chat(&self,chat:&ChatRecord)->io::Result<Option<NativeChatModelSelection>> {
        let Some(root)=self.directory(false)? else{return Ok(None)};
        let value=Self::read::<NativeChatModelSelection>(&root,&Self::chat_name(chat)?)?;
        if let Some(value)=&value {value.check(chat)?;}
        Ok(value)
    }
    pub(super) fn owner_request_for_chat(&self,chat:&ChatRecord)->io::Result<Option<String>> {
        let Some(root)=self.directory(false)? else{return Ok(None)};
        let Some(value)=Self::read::<NativeChatModelSelection>(&root,&Self::chat_name(chat)?)? else{return Ok(None)};
        if value.version!=1||value.execution_host_id!=chat.host_id||value.chat_id!=chat.id||value.conversation_id!=chat.conversation_id||value.logical_agent.agent_id!=chat.agent_id{return Err(invalid("Saved execution selection belongs to another logical chat"));}
        Ok(value.owner_request_id)
    }
    pub(super) fn remove_chat_if_current(&self,chat:&ChatRecord,expected:Sha256Digest)->io::Result<()> {
        let Some(root)=self.directory(false)? else{return Ok(())};let _lock=Self::lock(&root)?;let name=Self::chat_name(chat)?;
        let Some(current)=Self::read::<NativeChatModelSelection>(&root,&name)? else{return Ok(())};
        if current.identity()?!=expected || current.execution_host_id!=chat.host_id || current.chat_id!=chat.id || current.conversation_id!=chat.conversation_id {
            return Err(invalid("A newer selection replaced this imported takeover; it was preserved"));
        }
        std::fs::remove_file(root.path().join(name))?;private_fs::sync_directory(root.path())
    }
    pub(super) fn save_chat(&self,chat:&ChatRecord,expected:Option<Sha256Digest>,selection:&NativeChatModelSelection)->io::Result<()> {
        selection.check(chat)?;self.retain_variant(&selection.variant)?;
        let root=self.directory(true)?.unwrap();let _lock=Self::lock(&root)?;let name=Self::chat_name(chat)?;
        let current=Self::read::<NativeChatModelSelection>(&root,&name)?;
        if current.as_ref().map(NativeChatModelSelection::identity).transpose()?!=expected {return Err(invalid("Chat model selection changed; no newer selection was replaced"));}
        Self::write(&root,&name,selection,current.is_none())
    }
}

impl StartupFactory {
    pub(super) fn registered_owner_variants(&self,current_only:bool)->io::Result<Vec<NativeModelVariant>> {
        let mut current=Vec::new();let mut groups:BTreeMap<String,Vec<NativeModelVariant>>=BTreeMap::new();
        let preferred=if current_only {self.selections().defaults()?.map(|value|value.variant_id)}else{None};
        for variant in self.selections().variants()? {
            if variant.startup.execution_host_id!=self.manifest.execution_host_id {continue;}
            let agent=variant.agent()?;
            let Some(crate::native_launch_authority::NativeLaunchSelection::Registered{registry_root,agent_id,expected_config_hash})=&agent.launch_authority else {continue;};
            if !current_only {current.push(variant);continue;}
            let rows=crate::agents::inspect_readonly(registry_root).map_err(convert)?;
            let matches=rows.as_ref().and_then(|r|r["agents"].as_array()).is_some_and(|rows|rows.iter().any(|r|r["id"]==*agent_id&&r["config_hash"]==serde_json::json!(expected_config_hash)&&r["profile"]==agent.model.profile_id&&r["context_tokens"]==agent.model.context_tokens));
            if matches&&!crate::native_owner_retirement::variant_retired(&self.root,&self.manifest.execution_host_id,&variant)? {groups.entry(agent_id.clone()).or_default().push(variant);}
        }
        for (agent_id,variants) in groups {
            let logical=variants[0].agent()?.clone();
            // Restore the exact owner choice only inside this still-current slot.
            // Other ambiguous slots retain no implicit launch selection.
            let explicit=preferred.and_then(|id|variants.iter().find(|v|v.identity().ok()==Some(id)&&v.agent().is_ok_and(|a|a.agent_id==agent_id&&a.agent_id==logical.agent_id)).cloned());
            if let Some(variant)=if explicit.is_some(){explicit}else{choose_implicit_registered(&logical,variants)?} {current.push(variant);}
        }
        Ok(current)
    }
    pub(super) fn retain_owner_variant(&self,variant:&NativeModelVariant)->io::Result<Sha256Digest>{
        variant.validate(&self.root,&self.manifest.execution_host_id)?;
        if variant.startup.scope!=self.manifest.scope||!matches!(variant.agent()?.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Registered{..})) {return Err(invalid("Owner profile must retain the current platform and saved slot"));}
        self.verify_catalog_authority(variant.agent()?,self.manifest.defaults.access)?;
        self.selections().retain_variant(variant)
    }
    pub(super) fn catalog_metadata(&self)->io::Result<Vec<NativeModelChoice>> {
        // Display only already-retained variants and the bound startup roster.
        // Do not import/materialize external sources or resolve implicit defaults.
        let mut variants=self.selections().variants()?;
        for agent in &self.manifest.agents {variants.push(self.original_variant(agent)?);}
        let mut choices=BTreeMap::new();
        for variant in variants {
            let agent=variant.agent()?;
            let connection=agent.connection_id.clone().unwrap_or_else(||variant.startup.defaults.connection_id.clone());
            let verified=agent.launch_authority.clone().and_then(|selection|crate::native_launch_authority::NativeLaunchAuthority::select(selection,self.manifest.execution_host_id.clone(),agent.agent_id.clone(),connection.clone(),agent.model.clone()).ok()).and_then(|authority|authority.inspect().ok()).is_some_and(|inspection|match inspection {crate::native_launch_authority::NativeLaunchInspection::Registered(row)=>row.enabled,crate::native_launch_authority::NativeLaunchInspection::OwnerDefault(_)=>true,_=>false});
            let id=variant.identity()?;
            choices.insert(id,NativeModelChoice{id,execution_agent_id:agent.agent_id.clone(),connection_id:connection,model:agent.model.clone(),behavior_profile_id:agent.behavior_profile.id.clone(),runtime_manifest_sha256:agent.runtime_manifest.sha256,inference_recipe_sha256:agent.inference_recipe.sha256,available:verified,unavailable_reason:(!verified).then(||"This retained configuration is not currently enabled; no runtime check was performed by this display".into())});
        }
        Ok(choices.into_values().collect())
    }
    pub(super) fn verify_selected_registered_slot(&self,id:&str,hash:Sha256Digest)->io::Result<()> {
        // The Settings list is metadata-only. Enable checks only the selected
        // retained slot against current executable/tool and qualification pins.
        let mut variants=self.selections().variants()?;
        for agent in &self.manifest.agents {
            if matches!(&agent.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Registered{agent_id,expected_config_hash,..}) if agent_id==id&&*expected_config_hash==hash) {
                variants.push(self.original_variant(agent)?);
            }
        }
        let mut selected_error=None;
        for variant in variants {
            let agent=variant.agent()?;
            if matches!(&agent.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Registered{agent_id,expected_config_hash,..}) if agent_id==id&&*expected_config_hash==hash) {
                let result=(|| {
                    if !crate::native_model_admission::variant_visible(&self.root,&self.manifest.execution_host_id,variant.identity()?)?
                        || crate::native_owner_retirement::variant_retired(&self.root,&self.manifest.execution_host_id,&variant)? {
                        return Err(invalid("Selected saved slot is not currently admitted"));
                    }
                    self.verify_catalog_authority(agent,self.manifest.defaults.access)
                })();
                match result {Ok(())=>return Ok(()),Err(error)=>selected_error=Some(error)}
            }
        }
        Err(selected_error.unwrap_or_else(||invalid("No retained registered variant matches this exact saved slot/configuration; Validate it before Enable")))
    }
    fn qualified_remote_variant(&self,variant:&NativeModelVariant)->io::Result<bool> {
        let agent=variant.agent()?;
        if !matches!(agent.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Registered{..})) {return Ok(false);}
        // Retained profile/configuration authority is sufficient for owner selection.
        // Qualification history remains evidence, not permission to run.
        Ok(self.verify_catalog_authority(agent,self.manifest.defaults.access).is_ok()
            && !crate::native_owner_retirement::variant_retired(&self.root,&self.manifest.execution_host_id,variant)?)
    }
    pub(super) fn admit_trial_variant(&self,variant:&NativeModelVariant,proof:&NativeSupportingEvidence)->io::Result<Sha256Digest>{
        variant.validate(&self.root,&self.manifest.execution_host_id)?;
        let value:serde_json::Value=serde_json::from_slice(&pinned_read(proof,true,16*1024*1024)?).map_err(convert)?;
        let id=variant.identity()?;
        if variant.startup.scope!=self.manifest.scope||value["scope"]!=serde_json::to_value(variant.startup.scope).map_err(convert)?{return Err(invalid("Component qualification evidence cannot admit a production model profile"));}
        if !matches!(value["version"].as_u64(),Some(1|2))||value["trials"].as_array().is_none_or(|t|t.is_empty())||value["admitted_variants"].as_array().is_none_or(|rows|!rows.iter().any(|row|serde_json::from_value::<NativeModelVariant>(row.clone()).is_ok_and(|v|v.identity().ok()==Some(id)))){return Err(invalid("Native model admission lacks its exact full trial/variant proof"));}
        if value["version"]==2 && !crate::native_model_admission::records(&self.root,&self.manifest.execution_host_id)?.iter().any(|record|record.proof.sha256==proof.sha256&&record.variants.iter().any(|pin|crate::native_model_admission::pinned(pin).ok().and_then(|bytes|serde_json::from_slice::<NativeModelVariant>(&bytes).ok()).and_then(|v|v.identity().ok())==Some(id))) {
            return Err(invalid("Local model catalog admission requires its exact retained publication journal"));
        }
        let agent=variant.agent()?;
        let Some(crate::native_launch_authority::NativeLaunchSelection::Registered{registry_root,agent_id,expected_config_hash})=&agent.launch_authority else{return Err(invalid("An admitted model variant requires its exact saved registered slot"))};
        if agent_id!=&agent.agent_id{return Err(invalid("Admitted execution slot identity changed"));}
        self.verify_catalog_authority(agent,self.manifest.defaults.access)?;
        let current=crate::agents::execute(registry_root,&serde_json::to_vec(&serde_json::json!({"action":"proof","id":agent_id})).map_err(convert)?).map_err(convert)?;
        if current["evidence"]!=serde_json::to_value(&proof.path).map_err(convert)?||current["agents"][agent_id]!=serde_json::to_value(expected_config_hash).map_err(convert)?||current["source_commit"]!=value["source_commit"]{
            return Err(invalid("Current slot verification does not retain this exact qualification proof"));
        }
        let intent:NativeSupportingEvidence=serde_json::from_value(value["intent"].clone()).map_err(convert)?;
        let intent:serde_json::Value=serde_json::from_slice(&pinned_read(&intent,true,16*1024*1024)?).map_err(convert)?;
        if value["source_identity_sha256"]!=intent["source"]["source_identity_sha256"]||value["operation_id"]!=intent["operation_id"]||value["job_id"]!=intent["job_id"]||serde_json::to_value(variant.source_sha256).map_err(convert)?!=intent["source"]["startup_source"]["sha256"]{
            return Err(invalid("Native model admission source/job lineage changed"));
        }
        self.selections().retain_variant(variant)
    }
    pub(super) fn install_trial_selection(&self,chat:&ChatRecord,source_agent:&str,variant:&NativeModelVariant)->io::Result<NativeChatModelSelection>{
        let source=self.manifest.agents.iter().find(|a|a.agent_id==source_agent&&a.agent_id==chat.agent_id).ok_or_else(||invalid("Qualification source logical agent is not configured"))?;
        variant.validate(&self.root,&self.manifest.execution_host_id)?;
        if variant.startup.scope!=self.manifest.scope{
            return Err(invalid("Qualification must use a fresh saved chat and the complete accepted source platform"));
        }
        let trial=variant.agent()?;
        let Some(crate::native_launch_authority::NativeLaunchSelection::Qualification{permit})=&trial.launch_authority else{return Err(invalid("Qualification requires explicit retained owner-job authority"))};
        let connection=trial.connection_id.as_ref().unwrap_or(&variant.startup.defaults.connection_id);
        let authority=crate::native_launch_authority::qualification::NativeQualificationAuthority::select(permit.clone(),&chat.host_id,&trial.agent_id,connection,&trial.model)?;
        let mut execution_chat=chat.clone();execution_chat.agent_id=trial.agent_id.clone();authority.binds_chat(&execution_chat)?;
        authority.verify_artifacts(&trial.runtime_manifest,&trial.inference_recipe,trial.behavior_profile.manifest_sha256)?;
        let mut logical=source.clone();logical.resources=authority.snapshot_resources(&self.root,&source.resources)?;
        let selection=NativeChatModelSelection{version:1,execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,revision:1,logical_agent:logical,variant:variant.clone(),previous_sha256:None,owner_request_id:None};
        selection.check(chat)?;
        let execution=self.compose_variant(&selection.logical_agent,variant)?;
        self.verify_agent(&execution,chat.preferences.as_ref().and_then(|p|p.access).unwrap_or(self.manifest.defaults.access))?;
        if let Some(current)=self.selections().chat(chat)? {
            if current.identity()?!=selection.identity()?{return Err(invalid("A different selection already owns this qualification chat"));}
            return Ok(current);
        }
        if chat.core_binding.is_some()||self.root.join("tool-runtime/chats").join(chat.conversation_id.to_string()).join("native-chat-bootstrap.json").try_exists()?{
            return Err(invalid("An established task cannot be replaced by a qualification trial"));
        }
        self.selections().save_chat(chat,None,&selection)?;Ok(selection)
    }
    pub(super) fn catalog_choices(&self)->io::Result<Vec<NativeModelChoice>> {
        self.variants()?.into_iter().filter(|v|v.agent().is_ok_and(|a|!matches!(a.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Qualification{..})))).map(|v|{
            let a=v.agent()?;
            let unavailable_reason=self.verify_catalog_authority(a,self.manifest.defaults.access).err().map(|e|e.to_string());
            let available=unavailable_reason.is_none();
            Ok(NativeModelChoice{id:v.identity()?,execution_agent_id:a.agent_id.clone(),connection_id:a.connection_id.clone().unwrap_or_else(||v.startup.defaults.connection_id.clone()),model:a.model.clone(),behavior_profile_id:a.behavior_profile.id.clone(),runtime_manifest_sha256:a.runtime_manifest.sha256,inference_recipe_sha256:a.inference_recipe.sha256,available,unavailable_reason})
        }).collect()
    }
    /// Immutable startup templates plus current, genuinely admitted registered slots.
    /// Discovery is read-only; Off/Needs Verification slots gain no launch authority.
    pub(super) fn logical_agents(&self)->io::Result<Vec<NativeChatStartupAgent>> {
        let mut agents=BTreeMap::new();
        for agent in &self.manifest.agents {
            if !crate::native_owner_retirement::agent_retired(&self.root,&self.manifest.execution_host_id,agent,&self.manifest.defaults.connection_id)? {
                agents.insert(agent.agent_id.clone(),agent.clone());
            }
        }
        let mut admitted=BTreeMap::<String,(Sha256Digest,NativeChatStartupAgent)>::new();
        for record in crate::native_model_admission::effective_records(&self.root,&self.manifest.execution_host_id)? {
            for pin in record.variants {
                let variant:NativeModelVariant=serde_json::from_slice(&crate::native_model_admission::pinned(&pin)?)?;
                variant.validate(&self.root,&self.manifest.execution_host_id)?;
                if variant.startup.scope!=self.manifest.scope || crate::native_owner_retirement::variant_retired(&self.root,&self.manifest.execution_host_id,&variant)? {continue;}
                let agent=variant.agent()?;
                if !matches!(agent.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Registered{..})){continue;}
                // Stale full-resource evidence remains in the catalog/history,
                // but must not replace the new startup's current resources.
                if self.verify_catalog_authority(agent,self.manifest.defaults.access).is_err(){continue;}
                let identity=variant.identity()?;
                if admitted.get(&agent.agent_id).is_some_and(|(previous,_)|*previous!=identity) {return Err(invalid("Multiple current admitted templates claim the same logical agent"));}
                admitted.insert(agent.agent_id.clone(),(identity,agent.clone()));
            }
        }
        // SSH qualifications retain their full trial proof in the registered
        // catalog, rather than in the local-device lifecycle journal.
        for variant in self.selections().variants()? {
            let agent=variant.agent()?;
            if admitted.contains_key(&agent.agent_id) {continue;}
            if !self.qualified_remote_variant(&variant)? {continue;}
            let identity=variant.identity()?;
            admitted.insert(agent.agent_id.clone(),(identity,agent.clone()));
        }
        for (id,(_,agent)) in admitted {agents.insert(id,agent);}
        Ok(agents.into_values().collect())
    }
    pub(super) fn set_defaults(&self,expected:u64,logical:&str,id:Sha256Digest)->io::Result<NativeModelDefaults>{
        let agents=self.logical_agents()?;
        let base=agents.iter().find(|a|a.agent_id==logical).ok_or_else(||invalid("Default logical agent is not configured"))?;
        let variant=self.variant(id)?;self.verify_variant_for(base,&variant,self.manifest.defaults.access)?;
        self.selections().save_defaults(expected,logical,&variant)
    }
    pub(super) fn selected_defaults(&self)->io::Result<Option<NativeModelDefaults>> {
        let value=self.selections().defaults()?;
        if let Some(default)=&value {self.binding_variants()?.into_iter().find(|v|v.identity().ok()==Some(default.variant_id)).ok_or_else(||invalid("Retained explicit model default evidence is absent"))?;}
        match value {Some(value)=>Ok(Some(value)),None=>{
            let logical=self.manifest.agents.iter().find(|a|a.agent_id==self.manifest.defaults.initial_agent_id).ok_or_else(||invalid("Initial native default agent is absent"))?;
            let variant=if let Some(variant)=self.implicit_registered_default(logical)? {variant}else{
                if !self.current_registered_variants(logical)?.is_empty() {return Ok(None);}
                let original=self.original_variant(logical)?;
                if crate::native_owner_retirement::variant_retired(&self.root,&self.manifest.execution_host_id,&original)? {return Ok(None);}
                original
            };
            Ok(Some(NativeModelDefaults{version:1,execution_host_id:self.manifest.execution_host_id.clone(),revision:0,logical_agent_id:logical.agent_id.clone(),variant_id:variant.identity()?}))
        }}
    }
    fn current_registered_variants(&self,logical:&NativeChatStartupAgent)->io::Result<Vec<NativeModelVariant>> {
        let mut candidates=Vec::new();
        for variant in self.selections().variants()? {
            if variant.agent()?.agent_id==logical.agent_id&&self.qualified_remote_variant(&variant)? {candidates.push(variant);}
        }
        for admission in crate::native_model_admission::effective_records(&self.root,&self.manifest.execution_host_id)? {
            for pin in admission.variants {
                let variant:NativeModelVariant=serde_json::from_slice(&crate::native_model_admission::pinned(&pin)?)?;
                if variant.agent()?.agent_id==logical.agent_id && !crate::native_owner_retirement::variant_retired(&self.root,&self.manifest.execution_host_id,&variant)? {candidates.push(variant);}
            }
        }
        Ok(candidates)
    }
    fn implicit_registered_default(&self,logical:&NativeChatStartupAgent)->io::Result<Option<NativeModelVariant>> {
        let candidates=self.current_registered_variants(logical)?.into_iter().filter(|variant|self.verify_variant_for(logical,variant,self.manifest.defaults.access).is_ok()).collect();
        choose_implicit_registered(logical,candidates)
    }
    pub(super) fn verify_variant_for(&self,logical:&NativeChatStartupAgent,variant:&NativeModelVariant,access:OwnerAccessMode)->io::Result<NativeChatStartupAgent>{
        let execution=self.compose_variant(logical,variant)?;
        self.verify_catalog_authority(&execution,access)?;
        Ok(execution)
    }
    fn verify_catalog_authority(&self,agent:&NativeChatStartupAgent,access:OwnerAccessMode)->io::Result<()> {
        if let Some(authority)=self.verify_agent(agent,access)? {
            if matches!(authority.inspect().map_err(convert)?,crate::native_launch_authority::NativeLaunchInspection::Qualification(_)) {return Err(invalid("A qualification trial is not an admitted model selection"));}
        }
        Ok(())
    }
    pub(super) fn compose_variant(&self,logical:&NativeChatStartupAgent,variant:&NativeModelVariant)->io::Result<NativeChatStartupAgent>{
        variant.validate(&self.root,&self.manifest.execution_host_id)?;
        let mut execution=variant.agent()?.clone();
        if variant.startup.scope!=self.manifest.scope || !execution.behavior_profile.same_identity(&logical.behavior_profile) {
            return Err(invalid("Model selection must preserve the complete platform and accepted tool/cache behavior profile"));
        }
        execution.logical_profile_id=logical.logical_profile_id;
        execution.resources=logical.resources.clone();
        // Desktop execution belongs to this host, not to a saved inference
        // variant. Ordinary chats adopt the installed desktop worker revision;
        // isolated qualification snapshots keep their original resources.
        if !matches!(execution.launch_authority, Some(crate::native_launch_authority::NativeLaunchSelection::Qualification { .. })) {
            if let Some(host) = self.manifest.agents.iter().find(|agent| agent.agent_id == self.manifest.defaults.initial_agent_id) {
                execution.resources.desktop = host.resources.desktop.clone();
            }
        }
        execution.approved_capabilities=logical.approved_capabilities.clone();
        execution.remaining_attempts=logical.remaining_attempts;
        execution.idle_poll_interval_ms=logical.idle_poll_interval_ms;
        execution.vault=logical.vault.clone();
        Ok(execution)
    }
    fn imported_logical_template(&self,id:&str,profile:local_ai_core::ProfileId)->io::Result<NativeChatStartupAgent> {
        let mut logical=self.manifest.agents.iter().find(|a|a.agent_id==id)
            .or_else(||self.manifest.agents.iter().find(|a|a.agent_id==self.manifest.defaults.initial_agent_id)).cloned()
            .ok_or_else(||invalid("Install the complete local tool template for this logical agent"))?;
        // Newly composed destination metadata, not recovered source resources.
        logical.agent_id=id.into();logical.logical_profile_id=profile;Ok(logical)
    }
    pub(super) fn prepare_takeover(&self,chat:&ChatRecord,id:Sha256Digest,request:&str)->io::Result<NativeModelTakeoverPreparation> {
        // Existing local pointers stay byte-strict. Only a proved absent local
        // selection on an explicitly imported task gets the first-choice path.
        let saved=self.selections().chat(chat)?;
        let root=self.root.join("tool-runtime/chats").join(chat.conversation_id.to_string());
        let imported=if saved.is_none(){crate::service::read_device_relocation(&root,&self.root)?}else{None};
        if imported.is_none() {
            return Ok(NativeModelTakeoverPreparation{before:Some(self.resolve_selection(chat)?),after:self.propose_selection(chat,id,request)?,imported_origin:None});
        }
        let request_id=uuid::Uuid::parse_str(request).map_err(convert)?;
        if request_id.to_string()!=request{return Err(invalid("Use an exact owner takeover request identity"));}
        let scope=chat.core_binding.as_ref().and_then(|b|b.session.as_ref()).ok_or_else(||invalid("Imported Core logical scope is absent"))?;
        let view=local_ai_memory::ReadOnlyMemoryView::open(&root.join("core/memory.db"),std::time::Duration::from_millis(500)).map_err(convert)?;
        let active=view.active_goal_plan(scope.task_id).map_err(convert)?;
        let profile=active.goal.profile_id.ok_or_else(||invalid("Original Core logical profile is absent"))?;
        let proof=root.join("device-relocation.json");
        let pin=|path:PathBuf|->io::Result<NativeSupportingEvidence>{
            let parent=Root::open(path.parent().ok_or_else(||invalid("Imported metadata parent missing"))?).map_err(io::Error::other)?;
            let name=path.file_name().and_then(|n|n.to_str()).ok_or_else(||invalid("Imported metadata filename missing"))?;
            let (mut file,before)=parent.open_read(name).map_err(io::Error::other)?;
            if before.links!=1 || before.size<0 || before.size>16*1024*1024 || !private_fs::is_owner_private(&path)? {return Err(invalid("Unsafe imported selection metadata"));}
            let mut bytes=vec![];Read::by_ref(&mut file).take(16*1024*1024+1).read_to_end(&mut bytes)?;
            if bytes.len()>16*1024*1024 || file_state(&file)?!=before{return Err(invalid("Imported selection metadata changed during read"));}
            let pin=NativeSupportingEvidence{path,sha256:Sha256Digest::hash(&bytes)};
            crate::native_model_admission::pinned(&pin)?;Ok(pin)
        };
        let provenance=root.join("device-selection-provenance");
        let source_selection=if provenance.join("selection.json").try_exists()?{Some(pin(provenance.join("selection.json"))?)}else{None};
        let source_takeover=if provenance.join("takeover.json").try_exists()?{Some(pin(provenance.join("takeover.json"))?)}else{None};
        let origin=NativeImportedSelectionOrigin{relocation:pin(proof)?,logical_profile_id:profile,source_selection,source_takeover};
        origin.validate(chat)?;
        let logical=self.imported_logical_template(&chat.agent_id,profile)?;
        let variant=self.variant(id)?;
        self.verify_variant_for(&logical,&variant,chat.preferences.as_ref().and_then(|p|p.access).unwrap_or(self.manifest.defaults.access))?;
        let after=NativeChatModelSelection{version:1,execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,
            revision:1,logical_agent:logical,variant,previous_sha256:None,owner_request_id:Some(request.into())};
        let mut destination=chat.clone();destination.model=Some(after.variant.agent()?.model.clone());after.check(&destination)?;
        Ok(NativeModelTakeoverPreparation{before:None,after,imported_origin:Some(origin)})
    }
    pub(super) fn propose_selection(&self,chat:&ChatRecord,id:Sha256Digest,request:&str)->io::Result<NativeChatModelSelection>{
        let request_id=uuid::Uuid::parse_str(request).map_err(convert)?;
        if request_id.to_string()!=request {return Err(invalid("Use an exact owner takeover request identity"));}
        let old=self.resolve_selection(chat)?;
        let variant=self.variant(id)?;
        self.verify_variant_for(&old.logical_agent,&variant,chat.preferences.as_ref().and_then(|p|p.access).unwrap_or(self.manifest.defaults.access))?;
        self.pin_initial_selection(chat,&old)?;
        Ok(NativeChatModelSelection{version:1,execution_host_id:old.execution_host_id.clone(),chat_id:old.chat_id.clone(),conversation_id:old.conversation_id,revision:old.revision.checked_add(1).ok_or_else(||invalid("Chat selection revision exhausted"))?,logical_agent:old.logical_agent.clone(),variant,previous_sha256:Some(old.identity()?),owner_request_id:Some(request.into())})
    }
    pub(super) fn commit_selection(&self,chat:&ChatRecord,expected:Option<Sha256Digest>,selection:&NativeChatModelSelection)->io::Result<()> {
        self.verify_variant_for(&selection.logical_agent,&selection.variant,chat.preferences.as_ref().and_then(|p|p.access).unwrap_or(self.manifest.defaults.access))?;
        self.selections().save_chat(chat,expected,selection)
    }
    pub(super) fn pin_initial_selection(&self,chat:&ChatRecord,selection:&NativeChatModelSelection)->io::Result<()> {
        if let Some(current)=self.selections().chat(chat)? {
            if current.identity()?!=selection.identity()? {return Err(invalid("The chat model selection changed before worker preparation"));}
            return Ok(());
        }
        self.commit_selection(chat,None,selection)
    }
    pub(super) fn selections(&self)->SelectionStore{SelectionStore::new(&self.root,&self.manifest.execution_host_id)}
    pub(super) fn variants(&self)->io::Result<Vec<NativeModelVariant>> {
        self.binding_variants()?.into_iter().filter_map(|v|{let visible=(||Ok(crate::native_model_admission::variant_visible(&self.root,&self.manifest.execution_host_id,v.identity()?)? && !crate::native_owner_retirement::variant_retired(&self.root,&self.manifest.execution_host_id,&v)?))();match visible {Ok(true)=>Some(Ok(v)),Ok(false)=>None,Err(e)=>Some(Err(e))}}).collect()
    }
    /// Retained identities remain readable for exact cleanup and pinned history.
    /// This does not grant catalog availability or launch authority.
    pub(super) fn binding_variants(&self)->io::Result<Vec<NativeModelVariant>> {
        let mut sources=vec![(self.manifest.clone(),Sha256Digest::hash(&serde_json::to_vec(&self.manifest).map_err(convert)?))];
        for source in &self.manifest.profile_catalog_sources {
            let bytes=pinned_read(source,true,4*1024*1024)?;
            let manifest:NativeChatStartupManifest=serde_json::from_slice(&bytes).map_err(convert)?;
            manifest.validate(&self.root,&self.manifest.execution_host_id)?;
            sources.push((manifest,source.sha256));
        }
        let mut variants=self.selections().variants()?;
        for (startup,source_sha256) in sources {for agent in &startup.agents {variants.push(NativeModelVariant{version:1,source_sha256,startup:startup.clone(),source_agent_id:agent.agent_id.clone()});}}
        let mut unique=BTreeMap::new();
        for variant in variants {variant.validate(&self.root,&self.manifest.execution_host_id)?;let id=variant.identity()?;unique.insert(id,variant);}
        Ok(unique.into_values().collect())
    }
    pub(super) fn variant(&self,id:Sha256Digest)->io::Result<NativeModelVariant>{self.variants()?.into_iter().find(|v|v.identity().ok()==Some(id)).ok_or_else(||invalid("Select a verified native model catalog variant"))}
    pub(super) fn resolve_selection(&self,chat:&ChatRecord)->io::Result<NativeChatModelSelection> {
        if let Some(value)=self.selections().chat(chat)? {return Ok(value)}
        // Missing records on established chats always mean their original
        // profile, never the current new-chat default or a replacement template.
        let has_core=chat.core_binding.is_some()||self.root.join("tool-runtime/chats").join(chat.conversation_id.to_string()).join("native-chat-bootstrap.json").exists();
        let logical=if has_core {
            self.manifest.agents.iter().find(|a|a.agent_id==chat.agent_id).cloned().ok_or_else(||invalid("An established dynamic chat requires its retained selection or explicit takeover"))?
        } else {self.logical_agents()?.into_iter().find(|a|a.agent_id==chat.agent_id).ok_or_else(||invalid("Logical agent is not currently enrolled"))?};
        let defaults=if has_core{None}else{self.selected_defaults()?};
        let variant=if let Some(default)=defaults.filter(|d|d.logical_agent_id==chat.agent_id) {
            let variant=self.variant(default.variant_id)?;
            if chat.model.as_ref()==Some(&variant.agent()?.model){variant}else{return Err(invalid("The new chat model does not match its selected default"));}
        } else if !has_core {
            if let Some(variant)=self.implicit_registered_default(&logical)? {variant}
            else if self.manifest.agents.iter().any(|a|a.agent_id==logical.agent_id) {self.original_variant(&logical)?}
            else {return Err(invalid("The logical agent has no current admitted execution slot"));}
        } else {self.original_variant(&logical)?};
        let selection=NativeChatModelSelection{version:1,execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,revision:1,logical_agent:logical,variant,previous_sha256:None,owner_request_id:None};
        selection.check(chat)?;Ok(selection)
    }
    pub(super) fn original_variant(&self,logical:&NativeChatStartupAgent)->io::Result<NativeModelVariant>{
        Ok(NativeModelVariant{version:1,source_sha256:Sha256Digest::hash(&serde_json::to_vec(&self.manifest).map_err(convert)?),startup:self.manifest.clone(),source_agent_id:logical.agent_id.clone()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imported_manager_keeps_core_identity_with_fresh_host_default_local_resources() {
        let (_temp,manifest,_chat)=super::super::tests::fixture();
        let factory=StartupFactory {root:manifest.platform_config.state.directory.clone(),evidence_root:manifest.platform_config.state.directory.join("unused-imported-evidence"),manifest:manifest.clone(),owner_registry:Mutex::new(None),#[cfg(windows)] _native_vectors:Vec::new()};
        let original=local_ai_core::ProfileId::new();let manager=factory.imported_logical_template("M1",original).unwrap();
        assert_eq!(manager.agent_id,"M1");assert_eq!(manager.logical_profile_id,original);
        assert_eq!(serde_json::to_value(&manager.resources).unwrap(),serde_json::to_value(&manifest.agents[0].resources).unwrap());
        assert_eq!(factory.manifest.agents[0].agent_id,"D1","local template was not mutated or mistaken for source identity");
    }
    #[test]
    #[ignore="Actual imported owner Apply preparation, metadata-only and explicitly selected fixture"]
    fn actual_imported_owner_apply_prepares_exact_new_variant_without_old_selection_or_effects() {
        let root=PathBuf::from(std::env::var_os("LOCAL_AI_IMPORTED_MODEL_STATE").unwrap()).canonicalize().unwrap();
        let startup=PathBuf::from(std::env::var_os("LOCAL_AI_IMPORTED_MODEL_STARTUP").unwrap());
        let manifest:NativeChatStartupManifest=serde_json::from_slice(&std::fs::read(startup).unwrap()).unwrap();
        let chat:ChatRecord=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_IMPORTED_HISTORY_CHAT_RECORD").unwrap()).unwrap()).unwrap();
        let id:Sha256Digest=serde_json::from_value(serde_json::json!(std::env::var("LOCAL_AI_IMPORTED_MODEL_VARIANT").unwrap())).unwrap();
        let temporary=tempfile::tempdir().unwrap();
        let factory=StartupFactory {root:root.clone(),manifest,evidence_root:temporary.path().join("unused-model-artifacts"),owner_registry:Mutex::new(None),#[cfg(windows)] _native_vectors:Vec::new()};
        assert!(factory.selections().chat(&chat).unwrap().is_none());
        let prepared=factory.prepare_takeover(&chat,id,&uuid::Uuid::new_v4().to_string()).expect("full owner Apply preparation: explicit imported absence, local resources and selected variant verification");
        assert!(prepared.before.is_none());assert!(prepared.imported_origin.is_some());
        assert_eq!(prepared.after.revision,1);assert!(prepared.after.previous_sha256.is_none());assert_eq!(prepared.after.variant.identity().unwrap(),id);
        assert_eq!(prepared.after.logical_agent.agent_id,chat.agent_id);
        assert!(factory.selections().chat(&chat).unwrap().is_none(),"read-only preparation must not commit a model pointer");
        // Normal full-platform verification may retain metadata in this test's
        // temporary evidence cache. It must never publish the real chat pointer.
        assert!(factory.selections().chat(&chat).unwrap().is_none());
    }
    #[test]
    #[ignore="Actual imported normal owner/runtime preparation; enrolls destination-local mailbox only, never starts worker/inference/tools"]
    fn actual_imported_committed_choice_prepares_complete_local_runtime_without_dispatch() {
        let root=PathBuf::from(std::env::var_os("LOCAL_AI_IMPORTED_MODEL_STATE").unwrap()).canonicalize().unwrap();
        let manifest:NativeChatStartupManifest=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_IMPORTED_MODEL_STARTUP").unwrap()).unwrap()).unwrap();
        let chat:ChatRecord=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_IMPORTED_HISTORY_CHAT_RECORD").unwrap()).unwrap()).unwrap();
        let registry=PathBuf::from(std::env::var_os("LOCAL_AI_IMPORTED_OWNER_REGISTRY").unwrap()).canonicalize().unwrap();
        let temporary=tempfile::tempdir().unwrap();let folder=root.join("tool-runtime/chats").join(chat.conversation_id.to_string());
        let historical=["native-communication-route.json","native-communication-initial-intent.json","native-communication-initial-complete.json"]
            .map(|name|(name,std::fs::read(folder.join(name)).unwrap()));
        let queue=folder.join("owner-prompts.sqlite");let queue_bytes=std::fs::read(&queue).unwrap();
        let factory=StartupFactory{root:root.clone(),manifest,evidence_root:temporary.path().join("runtime-evidence"),owner_registry:Mutex::new(Some(registry)),#[cfg(windows)]_native_vectors:Vec::new()};
        let selection=factory.resolve_selection(&chat).unwrap();assert!(selection.owner_request_id.is_some());
        let request=NativeChatWorkerStartRequest{chat:chat.clone(),first_message:None,initial_request_id:None,queue_database:queue.clone()};
        factory.prepare_owner_start(&request,true).expect("normal owner preparation must select destination-local enrollment without source access");
        let config=factory.prepare(&request).expect("complete production runtime/resource preparation before any worker or model call");
        assert_eq!(config.logical_profile_id,selection.logical_agent.logical_profile_id);assert_eq!(config.chat.id,chat.id);assert_eq!(config.chat.core_binding,chat.core_binding);
        let route=crate::native_communication_enrollment::retained_native_communication_route(&root,&chat).unwrap().unwrap();
        assert!(route.scope.database.starts_with(folder.join("native-device-communication")));assert_eq!(route.scope.database.file_name().unwrap(),"communication.sqlite3");
        assert_eq!(route.scope.execution_host_id,chat.host_id);assert_eq!(route.scope.project_root,chat.target.root());
        if let CommunicationBinding::Selected(selected)=&config.resources.communication{assert_eq!(selected.database(),route.scope.database);assert!(selected.configured().is_ok());}else{panic!("normal imported runtime must expose the destination mailbox");}
        for(name,bytes)in historical{assert_eq!(std::fs::read(folder.join(name)).unwrap(),bytes,"source mail evidence remains unchanged");}
        assert_eq!(std::fs::read(queue).unwrap(),queue_bytes,"normal preparation never dispatches the retained owner queue");
        assert_eq!(factory.resolve_selection(&chat).unwrap().identity().unwrap(),selection.identity().unwrap());
        let foreign_vault=folder.join("core/tool-runtime/credentials.sqlite3");let foreign_bytes=std::fs::read(&foreign_vault).ok();
        let tool_count=crate::native_chat_worker::construct_runtime_without_work(&config).expect("same full worker runtime constructors, before any model/tool step");
        assert!(tool_count>0,"complete accepted catalog constructed and validated");println!("Complete native runtime constructed with {tool_count} tools; no model or tool step dispatched");
        assert_eq!(std::fs::read(&foreign_vault).ok(),foreign_bytes,"copied encrypted device vault stays untouched");
        assert_eq!(std::fs::read(&request.queue_database).unwrap(),queue_bytes,"runtime construction cannot dispatch owner prompts");
    }
    #[test]
    fn settings_metadata_never_materializes_broken_unselected_sources_and_enable_stays_deep() {
        let(_temp,mut manifest,chat)=super::super::tests::fixture();
        let root=manifest.platform_config.state.directory.clone();
        manifest.profile_catalog_sources.push(NativeSupportingEvidence{path:root.join("unrelated-missing-profile.json"),sha256:Sha256Digest::hash(b"missing source")});
        let factory=StartupFactory{root:root.clone(),evidence_root:root.join("must-not-create-display-evidence"),manifest:manifest.clone(),owner_registry:Mutex::new(None),#[cfg(windows)]_native_vectors:Vec::new()};
        assert!(!factory.evidence_root.exists());
        assert!(!factory.catalog_metadata().unwrap().is_empty());
        assert!(NativeChatWorkerFactory::retained_chat_model_selection(&factory,&chat).unwrap().is_none(),"An unpinned saved chat must not trigger implicit model admission");
        assert!(NativeChatWorkerFactory::model_defaults_metadata(&factory).unwrap().is_none());
        assert!(!factory.evidence_root.exists(),"Settings display must not import tools or model artifacts");
        let error=factory.verify_selected_registered_slot("D1",Sha256Digest::hash(b"unqualified selected slot")).unwrap_err();
        assert_eq!(error.to_string(),"No retained registered variant matches this exact saved slot/configuration; Validate it before Enable","No-match must be determined without touching the unrelated missing catalog source");
    }
    #[test]
    fn immutable_catalog_and_chat_pins_survive_new_defaults_and_exact_cas_reopen() {
        let (_temp,manifest,chat)=super::super::tests::fixture();
        let store=SelectionStore::new(&manifest.platform_config.state.directory,"H1");
        assert!(store.defaults().unwrap().is_none());assert!(store.chat(&chat).unwrap().is_none());
        assert!(!store.root.exists(),"Read-only discovery never creates settings");
        let original=NativeModelVariant{version:1,source_sha256:Sha256Digest::hash(b"synthetic complete typed startup metadata only"),startup:manifest.clone(),source_agent_id:"D1".into()};
        let mut next=original.clone();next.startup.agents[0].model.context_tokens=98304;
        // Store tests deliberately do not call factory admission; changing this
        // metadata alone is never proof that a resized runtime can execute.
        let pin=NativeChatModelSelection{version:1,execution_host_id:"H1".into(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,revision:1,logical_agent:manifest.agents[0].clone(),variant:original.clone(),previous_sha256:None,owner_request_id:None};
        store.save_chat(&chat,None,&pin).unwrap();
        let first=store.save_defaults(0,"D1",&original).unwrap();
        store.save_defaults(first.revision,"D1",&next).unwrap();
        let reopened=SelectionStore::new(&manifest.platform_config.state.directory,"H1");
        assert_eq!(reopened.chat(&chat).unwrap().unwrap().identity().unwrap(),pin.identity().unwrap());
        assert!(reopened.save_defaults(first.revision,"D1",&original).is_err());
        assert!(reopened.save_chat(&chat,None,&pin).is_err());
        assert_eq!(reopened.variants().unwrap().len(),2);
        let mut foreign=chat.clone();foreign.conversation_id=local_ai_core::ConversationId::new();assert!(reopened.chat(&foreign).is_err());
        let path=store.root.join(format!("variant-{}.json",original.identity().unwrap()));
        std::fs::remove_file(&path).unwrap();
        let root=Root::open(&store.root).unwrap();SelectionStore::write(&root,path.file_name().unwrap().to_str().unwrap(),&next,true).unwrap();
        assert!(reopened.variants().is_err(),"A catalog filename cannot retain a different variant");
    }
    #[test]
    fn execution_slot_view_cannot_change_logical_core_chat_identity() {
        let (_temp,manifest,chat)=super::super::tests::fixture();
        let mut destination=manifest.clone();destination.agents[0].agent_id="P91".into();
        let selection=NativeChatModelSelection{version:1,execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,revision:1,logical_agent:manifest.agents[0].clone(),variant:NativeModelVariant{version:1,source_sha256:Sha256Digest::hash(b"synthetic execution view only"),startup:destination,source_agent_id:"P91".into()},previous_sha256:None,owner_request_id:None};
        let execution=selection.execution_chat(&chat).unwrap();
        assert_eq!(execution.agent_id,"P91");assert_eq!(chat.agent_id,"D1");
        assert_eq!(execution.id,chat.id);assert_eq!(execution.conversation_id,chat.conversation_id);assert_eq!(execution.target,chat.target);assert_eq!(execution.core_binding,chat.core_binding);
        assert_eq!(selection.logical_agent.logical_profile_id,manifest.agents[0].logical_profile_id);
        let mut wrong=chat;wrong.model.as_mut().unwrap().context_tokens-=1024;assert!(selection.execution_chat(&wrong).is_err());
    }
    #[test]
    fn logical_discovery_does_not_enroll_retained_unadmitted_ids_or_rebind_pinned_chats() {
        let (_temp,manifest,chat)=super::super::tests::fixture();
        let factory=StartupFactory {root:manifest.platform_config.state.directory.clone(),evidence_root:manifest.platform_config.state.directory.join("discovery-evidence"),manifest:manifest.clone(),owner_registry:Mutex::new(None),#[cfg(windows)] _native_vectors:Vec::new()};
        assert_eq!(factory.logical_agents().unwrap().iter().map(|a|a.agent_id.as_str()).collect::<Vec<_>>(),vec!["D1"]);
        let mut unadmitted=NativeModelVariant {version:1,source_sha256:Sha256Digest::hash(b"retained metadata is not admission"),startup:manifest.clone(),source_agent_id:"C2".into()};
        unadmitted.startup.agents[0].agent_id="C2".into();
        factory.selections().retain_variant(&unadmitted).unwrap();
        assert!(!factory.logical_agents().unwrap().iter().any(|a|a.agent_id=="C2"));
        let original=factory.original_variant(&manifest.agents[0]).unwrap();
        let selection=NativeChatModelSelection {version:1,execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,revision:1,logical_agent:manifest.agents[0].clone(),variant:original,previous_sha256:None,owner_request_id:None};
        factory.selections().save_chat(&chat,None,&selection).unwrap();
        assert_eq!(factory.resolve_selection(&chat).unwrap().identity().unwrap(),selection.identity().unwrap());
        let mut unknown=chat;unknown.agent_id="C2".into();unknown.id="unadmitted-chat".into();unknown.conversation_id=local_ai_core::ConversationId::new();
        assert!(factory.resolve_selection(&unknown).is_err());
    }
    #[test]
    fn stale_runtime_catalog_is_unavailable_with_reason_and_saved_pins_are_not_rebound() {
        let (_temp,manifest,chat)=super::super::tests::fixture();
        let factory=StartupFactory{root:manifest.platform_config.state.directory.clone(),evidence_root:manifest.platform_config.state.directory.join("stale-runtime-evidence"),manifest:manifest.clone(),owner_registry:Mutex::new(None),#[cfg(windows)]_native_vectors:Vec::new()};
        // The fixture deliberately retains an unavailable runtime artifact.
        // This tests source projection and preserved pins, not model qualification.
        let variant=factory.original_variant(&manifest.agents[0]).unwrap();
        let selected=NativeChatModelSelection{version:1,execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,revision:1,logical_agent:manifest.agents[0].clone(),variant:variant.clone(),previous_sha256:None,owner_request_id:None};
        factory.selections().save_chat(&chat,None,&selected).unwrap();
        let defaults=factory.selections().save_defaults(0,"D1",&variant).unwrap();
        let catalog=factory.catalog_choices().unwrap();let entry=catalog.iter().find(|v|v.id==variant.identity().unwrap()).unwrap();
        assert!(!entry.available);assert!(entry.unavailable_reason.as_ref().is_some_and(|r|!r.is_empty()));
        assert_eq!(factory.selected_defaults().unwrap().unwrap().variant_id,defaults.variant_id);
        assert_eq!(factory.resolve_selection(&chat).unwrap().identity().unwrap(),selected.identity().unwrap());
        assert!(factory.verify_variant_for(&manifest.agents[0],&variant,manifest.defaults.access).is_err(),"Unavailable source can be displayed but cannot acquire launch authority");
    }
    #[test]
    fn current_registered_restore_honors_exact_owner_default_without_selecting_unrelated_slots() {
        let(_temp,manifest,_chat)=super::super::tests::fixture();
        let factory=StartupFactory{root:manifest.platform_config.state.directory.clone(),evidence_root:manifest.platform_config.state.directory.join("restore-evidence"),manifest:manifest.clone(),owner_registry:Mutex::new(None),#[cfg(windows)]_native_vectors:Vec::new()};
        let registry=manifest.platform_config.state.directory.join("restore-registry");
        let agent=&manifest.agents[0];
        crate::agents::execute(&registry,&serde_json::to_vec(&serde_json::json!({"action":"save","agent":{"id":agent.agent_id,"connection_id":"owner-profile","gpu":"0","profile":agent.model.profile_id,"context_tokens":agent.model.context_tokens,"role":"worker"}})).unwrap()).unwrap();
        let rows=crate::agents::inspect_readonly(&registry).unwrap().unwrap();
        let config_hash:Sha256Digest=serde_json::from_value(rows["agents"][0]["config_hash"].clone()).unwrap();
        let mut chosen=NativeModelVariant{version:1,source_sha256:Sha256Digest::hash(b"retained setup definition"),startup:manifest.clone(),source_agent_id:agent.agent_id.clone()};
        chosen.startup.agents[0].launch_authority=Some(crate::native_launch_authority::NativeLaunchSelection::Registered{registry_root:registry,agent_id:agent.agent_id.clone(),expected_config_hash:config_hash});
        chosen.startup.agents[0].connection_id=Some("owner-profile".into());
        let mut conflicting=chosen.clone();conflicting.startup.agents[0].connection_id=Some("retained-experiment".into());
        factory.selections().retain_variant(&chosen).unwrap();factory.selections().retain_variant(&conflicting).unwrap();
        assert!(factory.registered_owner_variants(true).unwrap().is_empty(),"Conflicting current definitions need an explicit choice");
        // Logical chat identity may differ from the execution slot. The exact
        // selected digest must still be a member of this current slot's group.
        let default=factory.selections().save_defaults(0,"D9",&chosen).unwrap();
        let restored=factory.registered_owner_variants(true).unwrap();assert_eq!(restored.len(),1);assert_eq!(restored[0].identity().unwrap(),chosen.identity().unwrap());
        let unrelated=factory.original_variant(agent).unwrap();
        factory.selections().save_defaults(default.revision,&agent.agent_id,&unrelated).unwrap();
        assert!(factory.registered_owner_variants(true).unwrap().is_empty(),"An unrelated default cannot resolve the ambiguous slot");
    }

    #[test]
    fn implicit_new_chat_choice_uses_only_one_current_registered_slot_not_bootstrap_or_trial() {
        let(_temp,manifest,_chat)=super::super::tests::fixture();let logical=manifest.agents[0].clone();
        let bootstrap=NativeModelVariant{version:1,source_sha256:Sha256Digest::hash(b"CPU catalog selection metadata only"),startup:manifest.clone(),source_agent_id:logical.agent_id.clone()};
        assert!(choose_implicit_registered(&logical,vec![bootstrap.clone()]).unwrap().is_none());
        let mut registered=bootstrap.clone();let agent=registered.startup.agents.iter_mut().find(|a|a.agent_id==logical.agent_id).unwrap();
        agent.launch_authority=Some(crate::native_launch_authority::NativeLaunchSelection::Registered{registry_root:manifest.platform_config.state.directory.join("fixture-registry"),agent_id:logical.agent_id.clone(),expected_config_hash:Sha256Digest::hash(b"exact registered config")});agent.connection_id=Some("new-qualified-connection".into());
        let chosen=choose_implicit_registered(&logical,vec![bootstrap,registered.clone(),registered.clone()]).unwrap().unwrap();assert_eq!(chosen.identity().unwrap(),registered.identity().unwrap());assert_eq!(chosen.agent().unwrap().connection_id.as_deref(),Some("new-qualified-connection"));
        let mut archived=registered.clone();archived.source_sha256=Sha256Digest::hash(b"another retained source wrapper");
        assert!(choose_implicit_registered(&logical,vec![registered.clone(),archived.clone()]).is_ok(),"A source wrapper alone is not another inference selection");
        archived.startup.agents[0].model.context_tokens+=4096;
        assert!(choose_implicit_registered(&logical,vec![registered,archived]).unwrap().is_none(),"Different contexts require an explicit choice without preventing service startup");
    }

}
