//! A fresh saved qualification chat may use copied mutable stores. This is a
//! custody change, never permission to remove a capability or alter its policy.
use super::*;
use crate::native_chat_startup::{NativeStartupResources,NativeStartupMemory,NativeStartupSkills,NativeStartupCommunication,NativeProjectScope};
use std::collections::BTreeMap;

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeQualificationResourceSnapshot {
    pub version:u16,
    pub execution_host_id:String,
    pub job_id:String,
    pub chat_id:String,
    pub root:PathBuf,
    pub source_resources_sha256:Sha256Digest,
    pub resources:NativeStartupResources,
    /// Initial consistent backup/tree identities. Running stores are mutable;
    /// this immutable receipt must never be reinterpreted as current contents.
    pub copied_trees:BTreeMap<String,Sha256Digest>,
}
impl NativeQualificationResourceSnapshot {
    pub(crate) fn load(pin:&NativeSupportingEvidence)->io::Result<Self>{serde_json::from_slice(&read(pin,true)?).map_err(error)}
    fn child(&self,path:&Path)->io::Result<()> {
        if !path.starts_with(&self.root)||path==self.root{return Err(error("Qualification resource escaped its private snapshot"));}
        let selected=if path.is_dir(){path}else{path.parent().ok_or_else(||error("Qualification resource parent absent"))?};
        let root=Root::open(selected)?;
        if root.path()!=selected||!private_fs::is_owner_private(selected)? {return Err(error("Qualification resource custody changed"));}
        Ok(())
    }
    fn scopes(&self,source:&[NativeProjectScope],derived:&mut Vec<NativeProjectScope>,target:&ChatTarget)->io::Result<()> {
        let exact=serde_json::to_value(&*derived)?==serde_json::to_value(source)?;
        if !exact {
            let Some(project)=target.source_project_id() else{return Err(error("General qualification scope cannot replace project mappings"))};
            let expected=NativeProjectScope{source_project_id:Some(project),scope:format!("qualification-{}",self.job_id)};
            if source.iter().any(|s|s.source_project_id==Some(project))||derived.len()!=source.len()+1
                ||serde_json::to_value(&derived[..source.len()])?!=serde_json::to_value(source)?
                ||serde_json::to_value(derived.last())?!=serde_json::to_value(Some(expected))? {return Err(error("Qualification changed an existing resource project scope"));}
        }
        *derived=source.to_vec();Ok(())
    }
    pub(crate) fn verify(&self,platform:&Path,permit:&NativeQualificationPermit,source:&NativeStartupResources)->io::Result<NativeStartupResources>{
        let expected=platform.join("native-connector-jobs").join(&permit.job_id);
        if self.version!=1||self.execution_host_id!=permit.execution_host_id||self.job_id!=permit.job_id||self.chat_id!=permit.chat_id
            ||!self.root.starts_with(&expected)||self.root==expected||self.source_resources_sha256!=digest(source)?
            ||self.copied_trees.values().any(|sha|*sha==Sha256Digest::from_bytes([0;32])) {
            return Err(error("Qualification resource snapshot differs from the complete source/job scope"));
        }
        let root=Root::open(&self.root)?;
        if root.path()!=self.root||!private_fs::is_owner_private(&self.root)?{return Err(error("Qualification snapshot root custody changed"));}
        let mut restored=self.resources.clone();let mut expected_trees=vec![];
        match (&source.memory,&mut restored.memory){
            (NativeStartupMemory::Disabled,NativeStartupMemory::Disabled)=>(),
            (NativeStartupMemory::Selected{root:old,scopes:old_scopes,..},NativeStartupMemory::Selected{root,scopes,..})=>{
                self.child(root)?;self.scopes(old_scopes,scopes,&permit.target)?;*root=old.clone();expected_trees.push("memory");
            },_=>return Err(error("Qualification removed or substituted full memory support")),
        }
        match (&source.skills,&mut restored.skills){
            (NativeStartupSkills::Disabled,NativeStartupSkills::Disabled)=>(),
            (NativeStartupSkills::Selected{library:old_library,published:old_published,alias_root:old_aliases,..},NativeStartupSkills::Selected{library,published,alias_root,..})=>{
                for p in [&*library,&*published,&*alias_root]{self.child(p)?;}
                *library=old_library.clone();*published=old_published.clone();*alias_root=old_aliases.clone();expected_trees.extend(["library","published","aliases"]);
            },_=>return Err(error("Qualification removed or substituted full skill support")),
        }
        match (&source.communication,&mut restored.communication){
            (NativeStartupCommunication::Disabled,NativeStartupCommunication::Disabled)=>(),
            (NativeStartupCommunication::OwnerRouted{scopes:old}|NativeStartupCommunication::Registered{scopes:old,..},NativeStartupCommunication::OwnerRouted{scopes})=>{
                // Fresh chats use the normal private solo enrollment; copying
                // another chat's peer registration would rebind its identity.
                self.scopes(old,scopes,&permit.target)?;restored.communication=source.communication.clone();
            },
            (NativeStartupCommunication::OwnerRouted{scopes:old}|NativeStartupCommunication::Registered{scopes:old,..},NativeStartupCommunication::Registered{database,scopes})=>{
                self.child(database)?;self.scopes(old,scopes,&permit.target)?;restored.communication=source.communication.clone();expected_trees.push("communication");
            },_=>return Err(error("Qualification removed or substituted full communication support")),
        }
        if expected_trees.iter().any(|name|!self.copied_trees.contains_key(*name))
            ||self.copied_trees.len()!=expected_trees.len()||serde_json::to_value(restored)?!=serde_json::to_value(source)? {
            return Err(error("Qualification changed accepted resource policy, support services or capability inventory"));
        }
        Ok(self.resources.clone())
    }
}
