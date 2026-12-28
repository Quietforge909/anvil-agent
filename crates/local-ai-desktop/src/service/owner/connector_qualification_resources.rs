//! Consistent full mutable-store copies for a fresh saved qualification chat.
//! Uses the same SQLite backup/checked-copy implementation as accepted paired
//! comparisons. Owner files/resources are never changed by snapshotting.
use crate::{native_chat_startup::{NativeStartupResources,NativeStartupMemory,NativeStartupSkills,NativeStartupCommunication,NativeProjectScope},native_launch_authority::qualification::resources::NativeQualificationResourceSnapshot,native_runtime_profile::NativeSupportingEvidence,owner_ui_registry::ChatRecord};
use crate::service::owner::skills::comparisons::foreground_executor::{copy_tree,tree_digest};
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::Root,private_fs};
use serde::Serialize;
use std::{collections::BTreeMap,io,path::{Path,PathBuf}};
fn error(value:impl std::fmt::Display)->io::Error{io::Error::other(value.to_string())}
fn directory(path:&Path)->io::Result<PathBuf>{
    if !path.exists(){private_fs::create_directory(path)?;}
    let root=Root::open(path)?;if !private_fs::is_owner_private(root.path())?{return Err(error("Qualification directories require private custody"));}Ok(root.path().into())
}
fn digest(value:&impl Serialize)->io::Result<Sha256Digest>{Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))}
fn scopes(scopes:&mut Vec<NativeProjectScope>,chat:&ChatRecord,job:&str){
    if let Some(project)=chat.target.source_project_id(){if !scopes.iter().any(|s|s.source_project_id==Some(project)){scopes.push(NativeProjectScope{source_project_id:Some(project),scope:format!("qualification-{job}")});}}
}
fn copy(source:&Path,destination:&Path)->io::Result<Sha256Digest>{copy_tree(source,destination)?;tree_digest(destination)}
pub(in crate::service) fn snapshot(platform:&Path,host:&str,job:&str,chat:&ChatRecord,source:&NativeStartupResources)->io::Result<(NativeStartupResources,NativeSupportingEvidence)>{
    if job.is_empty()||job.len()>96||!job.bytes().all(|c|c.is_ascii_alphanumeric()||b"-_".contains(&c))||chat.host_id!=host{return Err(error("Qualification snapshot requires exact owner job/chat scope"));}
    let jobs=directory(&platform.join("native-connector-jobs"))?;let job_root=directory(&jobs.join(job))?;
    if !chat.target.root().starts_with(&job_root){return Err(error("Qualification project must remain in its saved private job folder"));}
    // A partial copy is never overwritten or mistaken for an accepted copy.
    // The durable caller retains the final receipt before a trial may launch.
    let root=directory(&job_root.join(format!("resources-{}",uuid::Uuid::new_v4().simple())))?;
    let mut resources=source.clone();let mut copied_trees=BTreeMap::new();
    if let NativeStartupMemory::Selected{root:memory,scopes:project_scopes,..}=&mut resources.memory{
        let target=root.join("memory");copied_trees.insert("memory".into(),copy(memory,&target)?);*memory=target;scopes(project_scopes,chat,job);
    }
    if let NativeStartupSkills::Selected{library,published,alias_root,..}=&mut resources.skills{
        for(name,path)in [("library",library),("published",published),("aliases",alias_root)]{let target=root.join(name);copied_trees.insert(name.into(),copy(path,&target)?);*path=target;}
    }
    if let NativeStartupCommunication::OwnerRouted{scopes:project_scopes}|NativeStartupCommunication::Registered{scopes:project_scopes,..}=&resources.communication{
        let mut project_scopes=project_scopes.clone();scopes(&mut project_scopes,chat,job);
        // This is a new chat, so the normal owner-enrolled solo broker creates
        // its own exact chat/peer route. Never rebind an old copied peer row.
        resources.communication=NativeStartupCommunication::OwnerRouted{scopes:project_scopes};
    }
    let receipt=NativeQualificationResourceSnapshot{version:1,execution_host_id:host.into(),job_id:job.into(),chat_id:chat.id.clone(),root:root.clone(),source_resources_sha256:digest(source)?,resources:resources.clone(),copied_trees};
    let bytes=serde_json::to_vec(&receipt)?;let name="resources-snapshot.json";
    let directory=Root::open(&root)?;
    #[cfg(windows)] crate::private_state::atomic_new(&directory,name,&bytes)?;
    #[cfg(not(windows))] {use std::io::Write;let mut file=directory.create_private_child(name,false).map_err(error)?;file.write_all(&bytes)?;file.sync_all()?;private_fs::sync_directory(&root)?;}
    Ok((resources,NativeSupportingEvidence{path:root.join(name),sha256:Sha256Digest::hash(&bytes)}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{native_chat_startup::{NativeStartupRanking,NativeStartupSources,NativeStartupDesktop},native_session_policy::NativeSessionPolicy,owner_ui_registry::{OwnerUiRegistry,NewChat,SelectTarget}};
    #[test]
    fn snapshots_include_live_sqlite_wal_and_all_selected_stores_without_changing_source(){
        // Source-copy component proof, not full model/platform admission.
        let temp=tempfile::tempdir().unwrap();private_fs::restrict(temp.path()).unwrap();let platform=directory(&temp.path().join("platform")).unwrap();let metadata=directory(&temp.path().join("metadata")).unwrap();
        let owner=directory(&temp.path().join("owner-resources")).unwrap();for name in ["memory","library","published","aliases"]{directory(&owner.join(name)).unwrap();std::fs::write(owner.join(name).join("owner.txt"),name).unwrap();}
        let source_db=rusqlite::Connection::open(owner.join("memory/facts.sqlite")).unwrap();source_db.execute_batch("PRAGMA journal_mode=WAL;CREATE TABLE facts(value TEXT);INSERT INTO facts VALUES('retained only in WAL');").unwrap();
        let job="retained-source-copy";let project=directory(&directory(&directory(&platform.join("native-connector-jobs")).unwrap().join(job)).unwrap().join("project")).unwrap();
        let mut registry=OwnerUiRegistry::open(&metadata,&platform,"H1").unwrap();let chat=registry.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Source-copy component".into(),host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(project),conversation_id:None,model:None,created_ms:1}).unwrap();
        let source=NativeStartupResources{memory:NativeStartupMemory::Selected{root:owner.join("memory"),scopes:vec![NativeProjectScope{source_project_id:None,scope:"General".into()}],short_references:true,ranking:NativeStartupRanking::Disabled},skills:NativeStartupSkills::Selected{library:owner.join("library"),published:owner.join("published"),alias_root:owner.join("aliases"),staged:true,extend_instructions:true},vector:None,catalog_ranking:NativeStartupRanking::Disabled,source_discovery:NativeStartupSources::Disabled,communication:NativeStartupCommunication::OwnerRouted{scopes:vec![NativeProjectScope{source_project_id:None,scope:"General".into()}]},session_policy:NativeSessionPolicy::accepted(),thinking_preference:None,thinking_shares:local_ai_core::tool_interface::ThinkingShares{medium:20,high:30,max:50},desktop:NativeStartupDesktop::PendingProvider};
        let before=serde_json::to_value(&source).unwrap();let(resources,pin)=snapshot(&platform,"H1",job,&chat,&source).unwrap();let receipt=NativeQualificationResourceSnapshot::load(&pin).unwrap();
        assert_eq!(receipt.copied_trees.len(),4);assert_eq!(serde_json::to_value(&source).unwrap(),before);
        let NativeStartupMemory::Selected{root:copied,..}=resources.memory else{panic!("memory was removed")};
        assert!(!copied.join("facts.sqlite-wal").exists());assert!(!copied.join("facts.sqlite-shm").exists());
        let target=rusqlite::Connection::open(copied.join("facts.sqlite")).unwrap();assert_eq!(target.query_row("SELECT value FROM facts",[],|row|row.get::<_,String>(0)).unwrap(),"retained only in WAL");
        assert_eq!(source_db.query_row("SELECT count(*) FROM facts",[],|row|row.get::<_,u32>(0)).unwrap(),1);
        for name in ["memory","library","published","aliases"]{assert_eq!(std::fs::read(owner.join(name).join("owner.txt")).unwrap(),name.as_bytes());assert_eq!(std::fs::read(receipt.root.join(name).join("owner.txt")).unwrap(),name.as_bytes());}
    }
}
